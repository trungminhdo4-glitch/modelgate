// Package hf implements a read-only Hugging Face Hub API client.
//
// Read-only by construction: the client exposes GET requests only, validates
// repository identifiers and API base URLs before use, and caps response
// sizes. There is no code path that uploads, mutates, or deletes anything.
package hf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Repository types known to the client.
const (
	RepoModel   = "model"
	RepoDataset = "dataset"
)

// Sentinel errors.
var (
	// ErrNotFound is returned for HTTP 404 responses.
	ErrNotFound = errors.New("hf: resource not found")
	// ErrTooLarge is returned when a response exceeds the size cap.
	ErrTooLarge = errors.New("hf: response exceeds size limit")
	// ErrInvalidRepoID marks a rejected repository identifier.
	ErrInvalidRepoID = errors.New("invalid repository id")
	// ErrInvalidRepoType marks a rejected repository type.
	ErrInvalidRepoType = errors.New("invalid repository type")
	// ErrInvalidBaseURL marks a rejected API base URL.
	ErrInvalidBaseURL = errors.New("invalid api base url")
	// ErrRangeUnsupported is returned when a server answers a byte-range
	// request with anything other than exactly the requested bytes: it
	// ignored the Range header, sent too many or too few bytes, or reported
	// an inconsistent Content-Range.
	ErrRangeUnsupported = errors.New("hf: byte range not honoured")
)

// Response size caps (bytes). They bound memory use on hostile input.
const (
	maxMetaBody  = 16 << 20 // 16 MiB for API metadata
	maxRawBody   = 2 << 20  // 2 MiB for raw files (analysis cap is lower)
	maxTreePages = 64
	// MaxRangeBytes is the hard ceiling for one RawRange read, whatever the
	// caller asks for.
	MaxRangeBytes = 16 << 20
)

// maxRedirects bounds redirect chains; only same-origin redirects are followed.
const maxRedirects = 5

var (
	repoID         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)
	revSeg         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	defaultBaseURL = "https://huggingface.co"
	linkEntry      = regexp.MustCompile(`<([^>]*)>([^<]*)`)
	linkRelation   = regexp.MustCompile(`(?i);\s*rel\s*=\s*(?:"([^"]*)"|([^;,\s]+))`)
)

// ValidateRepoID rejects anything that is not a plain "owner/name" style id.
// This also blocks path traversal ("../") and scheme smuggling.
func ValidateRepoID(id string) error {
	if id == "" || len(id) > 256 || !repoID.MatchString(id) {
		return fmt.Errorf("%w: %q", ErrInvalidRepoID, id)
	}
	return nil
}

// ValidateRepoType accepts "model" or "dataset".
func ValidateRepoType(t string) error {
	switch t {
	case RepoModel, RepoDataset:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidRepoType, t)
	}
}

// ValidateRevision accepts branch names, tags and commit SHAs. Every slash
// separated segment must be plain (no "." or ".."), which keeps the revision
// from escaping the URL path it is embedded in.
func ValidateRevision(rev string) error {
	if rev == "" || len(rev) > 128 {
		return fmt.Errorf("invalid revision: %q", rev)
	}
	for _, seg := range strings.Split(rev, "/") {
		if seg == "." || seg == ".." || !revSeg.MatchString(seg) {
			return fmt.Errorf("invalid revision: %q", rev)
		}
	}
	return nil
}

// ValidateBaseURL validates the API base URL. Only http(s) without userinfo
// is allowed; this keeps --api-url from becoming an open redirect or a
// credential-smuggling vector.
func ValidateBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidBaseURL, err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("%w: scheme %q not allowed", ErrInvalidBaseURL, u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("%w: missing host", ErrInvalidBaseURL)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo not allowed", ErrInvalidBaseURL)
	}
	u.RawQuery, u.Fragment = "", ""
	u.Path = strings.TrimSuffix(u.Path, "/")
	return u, nil
}

// Sibling is one file entry of a repository as reported by the Hub API.
type Sibling struct {
	RFilename string `json:"rfilename"`
}

// Meta is the subset of the Hub repository metadata ModelGate needs.
type Meta struct {
	ID       string    `json:"id"`
	Sha      string    `json:"sha"`
	Siblings []Sibling `json:"siblings"`
	Private  bool      `json:"private"`
}

// LFS describes a Git-LFS stored blob.
type LFS struct {
	OID  string `json:"oid"`
	Size int64  `json:"size"`
}

// TreeEntry is one entry of the repository tree at a revision.
type TreeEntry struct {
	Type string `json:"type"` // "file" | "directory"
	Path string `json:"path"`
	OID  string `json:"oid"`
	Size int64  `json:"size"`
	LFS  *LFS   `json:"lfs,omitempty"`
}

// Fetcher is the read-only interface used by the analysis stage.
type Fetcher interface {
	Meta(ctx context.Context, repoType, id, rev string) (*Meta, error)
	Tree(ctx context.Context, repoType, id, rev string) ([]TreeEntry, error)
	Raw(ctx context.Context, repoType, id, rev, path string) ([]byte, error)
}

// RangeFetcher is implemented by fetchers that can read a bounded byte range
// of a file's resolved content (Git LFS objects included) without
// downloading the rest. It is optional: callers type-assert for it and fall
// back to reporting the file as unscanned when it is missing or fails.
type RangeFetcher interface {
	// RawRange returns exactly the bytes [offset, offset+length) of path, or
	// fewer when the file ends earlier, plus the total file size the server
	// reported. length must be in (0, MaxRangeBytes].
	RawRange(ctx context.Context, repoType, id, rev, path string, offset, length int64) (data []byte, total int64, err error)
}

// Client talks to a Hugging Face-compatible API over GET only.
type Client struct {
	base      *url.URL
	hc        *http.Client
	userAgent string
	// rangeRedirect decides whether RawRange may follow a redirect that
	// leaves the API origin. Nil means never (every other request always
	// stays same-origin).
	rangeRedirect func(*url.URL) bool
}

// NewClient builds a client for baseURL. An empty baseURL selects the public
// Hugging Face endpoint; tests and mirrors pass their own URL.
func NewClient(baseURL string, timeout time.Duration) (*Client, error) {
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	base, err := ValidateBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	c := &Client{
		base:      base,
		hc:        &http.Client{Timeout: timeout},
		userAgent: "modelgate/readonly (+https://github.com/trungminhdo4-glitch/modelgate)",
	}
	// Read-only by construction means exactly one egress host. Go follows up to
	// 10 redirects (including cross-origin) by default; bound that to a small
	// cap and reject any redirect that is not same-origin with the API base.
	c.hc.CheckRedirect = c.checkRedirect
	if strings.EqualFold(base.Scheme, "https") && strings.EqualFold(base.Hostname(), "huggingface.co") && effectivePort(base) == "443" {
		c.rangeRedirect = isHubCDN
	}
	return c, nil
}

// isHubCDN reports whether u is a Hugging Face content host that the public
// Hub redirects /resolve/ requests for Git LFS and Xet objects to (for
// example us.aws.cdn.hf.co, cas-bridge.xethub.hf.co, cdn-lfs.huggingface.co):
// HTTPS on port 443, no userinfo, host hf.co or *.hf.co or *.huggingface.co.
// Only RawRange consults it, and only when the API base is the public Hub.
func isHubCDN(u *url.URL) bool {
	if u == nil || u.User != nil || !strings.EqualFold(u.Scheme, "https") || effectivePort(u) != "443" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "hf.co" || strings.HasSuffix(h, ".hf.co") || strings.HasSuffix(h, ".huggingface.co")
}

// checkRangeRedirect is checkRedirect for RawRange: same-origin hops are
// allowed as everywhere, and off-origin hops only when rangeRedirect
// accepts the target. The redirect cap and userinfo ban still apply.
func (c *Client) checkRangeRedirect(req *http.Request, via []*http.Request) error {
	err := c.checkRedirect(req, via)
	if err == nil || len(via) >= maxRedirects || req.URL.User != nil {
		return err
	}
	if c.rangeRedirect != nil && c.rangeRedirect(req.URL) {
		return nil
	}
	return err
}

// checkRedirect rejects redirects that leave the API base origin (scheme,
// host, port), carry userinfo, or exceed the redirect cap. Combined with
// GET-only requests, a hostile or misbehaving server cannot pivot the client
// to another host or re-disclose a different source.
func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("hf: stopped after %d redirects", maxRedirects)
	}
	if len(via) == 0 {
		return nil
	}
	target := req.URL
	if target.User != nil {
		return fmt.Errorf("hf: redirect to %q: userinfo not allowed", target.Redacted())
	}
	if !sameOrigin(c.base, target) {
		return fmt.Errorf("hf: cross-origin redirect to %q blocked", target.Redacted())
	}
	return nil
}

// sameOrigin reports whether a and b share scheme, host and effective port.
func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

// HTTPError reports a non-2xx response.
type HTTPError struct {
	StatusCode int
	URL        string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("hf: GET %s: unexpected status %d", e.URL, e.StatusCode)
}

// IsNotFound reports whether err came from an HTTP 404.
func IsNotFound(err error) bool {
	if errors.Is(err, ErrNotFound) {
		return true
	}
	var he *HTTPError
	return errors.As(err, &he) && he.StatusCode == http.StatusNotFound
}

// get performs a bounded GET request and returns the body and response headers.
func (c *Client) get(ctx context.Context, u string, limit int64) ([]byte, *http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "*/*")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("hf: GET %s: %w", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil, fmt.Errorf("%w: GET %s", ErrNotFound, u)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, &HTTPError{StatusCode: resp.StatusCode, URL: u}
	}
	limited := io.LimitReader(resp.Body, limit+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, nil, fmt.Errorf("hf: reading %s: %w", u, err)
	}
	if int64(len(body)) > limit {
		return nil, nil, fmt.Errorf("%w: %s", ErrTooLarge, u)
	}
	return body, resp, nil
}

// apiPrefix maps the repository type to the API path segment.
func apiPrefix(repoType string) (string, error) {
	switch repoType {
	case RepoModel:
		return "/api/models", nil
	case RepoDataset:
		return "/api/datasets", nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidRepoType, repoType)
	}
}

// repoRoot maps the repository type to the raw-content path segment.
func repoRoot(repoType string) (string, error) {
	switch repoType {
	case RepoModel:
		return "", nil
	case RepoDataset:
		return "/datasets", nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidRepoType, repoType)
	}
}

// escapeRev escapes each slash-separated segment of a revision name.
func escapeRev(rev string) string {
	parts := strings.Split(rev, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// escapeID escapes each segment of an "owner/name" identifier.
func escapeID(id string) string {
	parts := strings.Split(id, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// escapePath escapes each segment of a repository-relative file path.
func escapePath(p string) string {
	parts := strings.Split(p, "/")
	for i, s := range parts {
		parts[i] = url.PathEscape(s)
	}
	return strings.Join(parts, "/")
}

// validateFilePath rejects traversal and absolute paths in file references.
// The check is per segment, under both '/' and '\': an empty, "." or ".."
// segment is refused, while names that merely contain dots ("weights..bin")
// are ordinary Hub files and must not abort the scan.
func validateFilePath(p string) error {
	if p == "" || strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || strings.ContainsRune(p, 0) {
		return fmt.Errorf("invalid file path: %q", p)
	}
	for _, seg := range strings.Split(strings.ReplaceAll(p, `\`, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid file path: %q", p)
		}
	}
	return nil
}

// Meta fetches repository metadata, optionally at a specific revision.
// An empty rev selects the default branch.
func (c *Client) Meta(ctx context.Context, repoType, id, rev string) (*Meta, error) {
	if err := ValidateRepoType(repoType); err != nil {
		return nil, err
	}
	if err := ValidateRepoID(id); err != nil {
		return nil, err
	}
	prefix, err := apiPrefix(repoType)
	if err != nil {
		return nil, err
	}
	u := c.base.String() + prefix + "/" + escapeID(id)
	if rev != "" {
		if err := ValidateRevision(rev); err != nil {
			return nil, err
		}
		u += "/revision/" + escapeRev(rev)
	}
	body, _, err := c.get(ctx, u, maxMetaBody)
	if err != nil {
		return nil, err
	}
	return ParseMeta(body)
}

// ParseMeta decodes repository metadata JSON.
func ParseMeta(body []byte) (*Meta, error) {
	m := &Meta{}
	if err := json.Unmarshal(body, m); err != nil {
		return nil, fmt.Errorf("hf: decoding metadata: %w", err)
	}
	return m, nil
}

// Tree fetches the recursive file tree at a revision.
func (c *Client) Tree(ctx context.Context, repoType, id, rev string) ([]TreeEntry, error) {
	if err := ValidateRepoType(repoType); err != nil {
		return nil, err
	}
	if err := ValidateRepoID(id); err != nil {
		return nil, err
	}
	if err := ValidateRevision(rev); err != nil {
		return nil, err
	}
	prefix, err := apiPrefix(repoType)
	if err != nil {
		return nil, err
	}
	root, err := url.Parse(c.base.String() + prefix + "/" + escapeID(id) + "/tree/" + escapeRev(rev) + "?recursive=true")
	if err != nil {
		return nil, err
	}
	// A pagination link or redirect may change the query, but it must stay on
	// the same repository tree endpoint and origin.
	validate := func(next *url.URL) error {
		if next.Scheme != root.Scheme || !strings.EqualFold(next.Host, root.Host) ||
			next.EscapedPath() != root.EscapedPath() || next.User != nil || next.Fragment != "" {
			return errors.New("hf: tree pagination points outside the repository tree endpoint")
		}
		return nil
	}
	hc := *c.hc
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("hf: too many tree redirects")
		}
		return validate(req.URL)
	}
	paged := *c
	paged.hc = &hc

	var tree []TreeEntry
	seen := make(map[string]bool)
	remaining := int64(maxMetaBody)
	for next := root; next != nil; {
		if len(seen) >= maxTreePages {
			return nil, fmt.Errorf("%w: tree exceeds %d pages", ErrTooLarge, maxTreePages)
		}
		key := next.String()
		if seen[key] {
			return nil, errors.New("hf: tree pagination cycle")
		}
		seen[key] = true
		body, resp, err := paged.get(ctx, key, remaining)
		if err != nil {
			if len(seen) > 1 && IsNotFound(err) {
				return nil, fmt.Errorf("hf: tree page %d was not found", len(seen))
			}
			return nil, err
		}
		remaining -= int64(len(body))
		entries, err := ParseTree(body)
		if err != nil {
			return nil, err
		}
		tree = append(tree, entries...)
		next, err = nextTreePage(resp.Request.URL, resp.Header.Values("Link"))
		if err != nil {
			return nil, err
		}
		if next != nil {
			if err := validate(next); err != nil {
				return nil, err
			}
		}
	}
	return tree, nil
}

func nextTreePage(current *url.URL, headers []string) (*url.URL, error) {
	var next *url.URL
	for _, header := range headers {
		for _, entry := range linkEntry.FindAllStringSubmatch(header, -1) {
			rel := linkRelation.FindStringSubmatch(entry[2])
			if rel == nil || !slices.Contains(strings.Fields(rel[1]+rel[2]), "next") {
				continue
			}
			if next != nil || entry[1] == "" {
				return nil, errors.New("hf: ambiguous or empty next tree page")
			}
			var err error
			next, err = current.Parse(entry[1])
			if err != nil {
				return nil, errors.New("hf: invalid next tree page URL")
			}
		}
	}
	return next, nil
}

// ParseTree decodes a repository tree JSON document. Every entry path is
// validated: traversal, absolute paths and NUL bytes make the whole tree
// unusable, so a hostile server can never steer a fetch outside the
// repository (defense in depth next to Client.Raw).
func ParseTree(body []byte) ([]TreeEntry, error) {
	var entries []TreeEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("hf: decoding tree: %w", err)
	}
	for _, e := range entries {
		if err := validateFilePath(e.Path); err != nil {
			return nil, fmt.Errorf("hf: tree: %w", err)
		}
	}
	return entries, nil
}

// Raw fetches one repository file at a revision as bytes.
func (c *Client) Raw(ctx context.Context, repoType, id, rev, path string) ([]byte, error) {
	if err := ValidateRepoType(repoType); err != nil {
		return nil, err
	}
	if err := ValidateRepoID(id); err != nil {
		return nil, err
	}
	if err := ValidateRevision(rev); err != nil {
		return nil, err
	}
	if err := validateFilePath(path); err != nil {
		return nil, err
	}
	root, err := repoRoot(repoType)
	if err != nil {
		return nil, err
	}
	u := c.base.String() + root + "/" + escapeID(id) + "/raw/" + escapeRev(rev) + "/" + escapePath(path)
	body, _, err := c.get(ctx, u, maxRawBody)
	return body, err
}

// RawRange reads bytes [offset, offset+length) of one repository file at a
// revision through the /resolve/ endpoint, which serves the real content of
// Git LFS objects. It sends a single-range GET and accepts only a 206 whose
// Content-Range and body match the request exactly; a server that ignores
// Range (200) is cut off after the cap and reported as ErrRangeUnsupported,
// so the full object is never downloaded. Redirects must stay same-origin,
// except that with the public Hub as API base a hop to a Hugging Face CDN
// host (isHubCDN) is allowed for this request only.
func (c *Client) RawRange(ctx context.Context, repoType, id, rev, path string, offset, length int64) ([]byte, int64, error) {
	if err := ValidateRepoType(repoType); err != nil {
		return nil, 0, err
	}
	if err := ValidateRepoID(id); err != nil {
		return nil, 0, err
	}
	if err := ValidateRevision(rev); err != nil {
		return nil, 0, err
	}
	if err := validateFilePath(path); err != nil {
		return nil, 0, err
	}
	if offset < 0 || length <= 0 || length > MaxRangeBytes {
		return nil, 0, fmt.Errorf("hf: invalid byte range offset=%d length=%d", offset, length)
	}
	root, err := repoRoot(repoType)
	if err != nil {
		return nil, 0, err
	}
	u := c.base.String() + root + "/" + escapeID(id) + "/resolve/" + escapeRev(rev) + "/" + escapePath(path)
	last := offset + length - 1
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "*/*")
	// identity: a compressed body would make byte offsets meaningless.
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", offset, last))
	// The public Hub serves LFS content from its CDN after a 302; only this
	// bounded GET may follow that hop (see isHubCDN).
	hc := *c.hc
	hc.CheckRedirect = c.checkRangeRedirect
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("hf: GET %s: %w", u, err)
	}
	// Closing without draining drops the connection, so an ignored Range
	// never turns into a full download.
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, 0, fmt.Errorf("%w: GET %s", ErrNotFound, u)
	case resp.StatusCode == http.StatusOK:
		return nil, 0, fmt.Errorf("%w: GET %s answered 200 instead of 206", ErrRangeUnsupported, u)
	case resp.StatusCode != http.StatusPartialContent:
		return nil, 0, &HTTPError{StatusCode: resp.StatusCode, URL: u}
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		return nil, 0, fmt.Errorf("%w: GET %s: content-encoding %q", ErrRangeUnsupported, u, ce)
	}
	start, end, total, ok := parseContentRange(resp.Header.Get("Content-Range"))
	// The server may shorten the range only where the file ends.
	if !ok || start != offset || end > last || (end < last && end != total-1) {
		return nil, 0, fmt.Errorf("%w: GET %s: content-range %q for bytes=%d-%d",
			ErrRangeUnsupported, u, resp.Header.Get("Content-Range"), offset, last)
	}
	want := end - start + 1
	body, err := io.ReadAll(io.LimitReader(resp.Body, want+1))
	if err != nil {
		return nil, 0, fmt.Errorf("hf: reading %s: %w", u, err)
	}
	if int64(len(body)) != want {
		return nil, 0, fmt.Errorf("%w: GET %s: got %d byte(s), content-range promised %d",
			ErrRangeUnsupported, u, len(body), want)
	}
	return body, total, nil
}

// parseContentRange parses "bytes start-end/total" with a known total.
func parseContentRange(v string) (start, end, total int64, ok bool) {
	rest, found := strings.CutPrefix(strings.TrimSpace(v), "bytes ")
	if !found {
		return 0, 0, 0, false
	}
	span, size, found := strings.Cut(rest, "/")
	if !found {
		return 0, 0, 0, false
	}
	a, b, found := strings.Cut(span, "-")
	if !found {
		return 0, 0, 0, false
	}
	var err error
	if start, err = strconv.ParseInt(a, 10, 64); err != nil {
		return 0, 0, 0, false
	}
	if end, err = strconv.ParseInt(b, 10, 64); err != nil {
		return 0, 0, 0, false
	}
	if total, err = strconv.ParseInt(size, 10, 64); err != nil {
		return 0, 0, 0, false
	}
	if start < 0 || end < start || total <= end {
		return 0, 0, 0, false
	}
	return start, end, total, true
}
