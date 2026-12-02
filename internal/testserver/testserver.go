// Package testserver provides an in-process, Hugging Face compatible API
// fixture. The server answers GET requests only, records every method and
// path it receives, and serves repository snapshots from memory or disk.
//
// It exists so that the full `modelgate check` pipeline can be exercised
// without any network access — CI runs entirely offline against it.
package testserver

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// File is one repository file served by the fixture.
type File struct {
	Path    string
	Content []byte
	OID     string // git-object-style hash; derived from Content when empty
	Size    int64  // reported size; derived from Content when 0
	LFSOID  string // set to simulate Git-LFS stored content
	Type    string // tree entry type; defaults to "file" (lets tests simulate hostile servers)
}

// RangeMode selects how the /resolve/ endpoint answers byte-range requests,
// so tests can simulate honest and misbehaving servers.
type RangeMode string

// Range modes for Config.Range.
const (
	RangeHonour   RangeMode = ""         // 206 with exactly the requested bytes
	RangeIgnore   RangeMode = "ignore"   // 200 with the full content, Range ignored
	RangeTruncate RangeMode = "truncate" // 206 whose body is shorter than its Content-Range
	RangeLieSize  RangeMode = "lie-size" // 206 whose Content-Range total is wrong
	RangeOverlong RangeMode = "overlong" // 206 with more bytes than requested
)

// Config describes one fixture repository.
type Config struct {
	ID        string            // e.g. "fixture/benign"
	RepoType  string            // "model" or "dataset"
	Current   string            // revision served without a revision suffix
	Revisions map[string][]File // revision -> files
	Range     RangeMode         // /resolve/ byte-range behaviour
}

// Server is a running fixture endpoint.
type Server struct {
	cfg     Config
	srv     *httptest.Server
	mu      sync.Mutex
	methods []string
	paths   []string
	ranges  []string
	served  map[string]int64
}

// New starts a fixture server. The caller must call Close.
func New(cfg Config) (*Server, error) {
	if cfg.ID == "" || cfg.Current == "" {
		return nil, errors.New("testserver: ID and Current are required")
	}
	if len(cfg.Revisions) == 0 {
		return nil, errors.New("testserver: at least one revision is required")
	}
	if _, ok := cfg.Revisions[cfg.Current]; !ok {
		return nil, fmt.Errorf("testserver: current revision %q not in Revisions", cfg.Current)
	}
	if cfg.RepoType == "" {
		cfg.RepoType = "model"
	}
	for rev, files := range cfg.Revisions {
		for i := range files {
			if files[i].OID == "" {
				sum := sha1.Sum(files[i].Content)
				files[i].OID = hex.EncodeToString(sum[:])
			}
			if files[i].Size == 0 {
				files[i].Size = int64(len(files[i].Content))
			}
		}
		cfg.Revisions[rev] = files
	}
	s := &Server{cfg: cfg, served: map[string]int64{}}
	s.srv = httptest.NewServer(s)
	return s, nil
}

// FromDir loads a repository snapshot from a directory tree. File paths are
// relative to dir and use forward slashes.
func FromDir(repoType, id, rev, dir string) (Config, error) {
	var files []File
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files = append(files, File{
			Path:    filepath.ToSlash(rel),
			Content: content,
		})
		return nil
	})
	if err != nil {
		return Config{}, err
	}
	return Config{
		ID:        id,
		RepoType:  repoType,
		Current:   rev,
		Revisions: map[string][]File{rev: files},
	}, nil
}

// URL returns the base URL of the running fixture.
func (s *Server) URL() string { return s.srv.URL }

// Close shuts the fixture down.
func (s *Server) Close() { s.srv.Close() }

// Methods returns a copy of every HTTP method received, in order.
func (s *Server) Methods() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.methods...)
}

// Paths returns a copy of every request path received, in order.
func (s *Server) Paths() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.paths...)
}

// Ranges returns the Range header of every request, in order ("" when absent).
func (s *Server) Ranges() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.ranges...)
}

// BodyBytes returns how many content bytes the server wrote for paths ending
// in suffix, across /raw/ and /resolve/ requests.
func (s *Server) BodyBytes(suffix string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for p, b := range s.served {
		if strings.HasSuffix(p, suffix) {
			n += b
		}
	}
	return n
}

func (s *Server) countServed(path string, n int) {
	s.mu.Lock()
	s.served[path] += int64(n)
	s.mu.Unlock()
}

// NonGET returns every request that was not a plain GET.
func (s *Server) NonGET() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for i, m := range s.methods {
		if m != http.MethodGet {
			out = append(out, fmt.Sprintf("%s %s", m, s.paths[i]))
		}
	}
	return out
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.methods = append(s.methods, r.Method)
	s.paths = append(s.paths, r.URL.Path)
	s.ranges = append(s.ranges, r.Header.Get("Range"))
	s.mu.Unlock()

	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch {
	case strings.HasPrefix(r.URL.Path, "/api/models/") || strings.HasPrefix(r.URL.Path, "/api/datasets/"):
		s.serveAPI(w, r.URL.Path)
	case strings.Contains(r.URL.Path, "/resolve/"):
		s.serveResolve(w, r)
	default:
		s.serveRaw(w, r.URL.Path)
	}
}

// serveAPI handles /api/{models|datasets}/... routes.
func (s *Server) serveAPI(w http.ResponseWriter, path string) {
	rest := path
	for _, prefix := range []string{"/api/models/", "/api/datasets/"} {
		if strings.HasPrefix(rest, prefix) {
			rest = strings.TrimPrefix(rest, prefix)
			break
		}
	}
	var rev string
	isTree := false
	switch {
	case rest == s.cfg.ID:
		rev = s.cfg.Current
	case strings.HasPrefix(rest, s.cfg.ID+"/revision/"):
		rev = strings.TrimPrefix(rest, s.cfg.ID+"/revision/")
	case strings.HasPrefix(rest, s.cfg.ID+"/tree/"):
		rev = strings.TrimPrefix(rest, s.cfg.ID+"/tree/")
		isTree = true
	default:
		http.NotFound(w, nil)
		return
	}
	files, ok := s.cfg.Revisions[rev]
	if !ok {
		http.NotFound(w, nil)
		return
	}
	if isTree {
		s.writeTree(w, files)
		return
	}
	s.writeMeta(w, rev, files)
}

type metaSibling struct {
	RFilename string `json:"rfilename"`
}

type metaResponse struct {
	ID       string        `json:"id"`
	Sha      string        `json:"sha"`
	Siblings []metaSibling `json:"siblings"`
	Private  bool          `json:"private"`
}

func (s *Server) writeMeta(w http.ResponseWriter, rev string, files []File) {
	resp := metaResponse{ID: s.cfg.ID, Sha: rev, Siblings: make([]metaSibling, 0, len(files))}
	for _, f := range files {
		resp.Siblings = append(resp.Siblings, metaSibling{RFilename: f.Path})
	}
	writeJSON(w, resp)
}

func (s *Server) writeTree(w http.ResponseWriter, files []File) {
	entries := make([]map[string]any, 0, len(files))
	for _, f := range files {
		typ := f.Type
		if typ == "" {
			typ = "file"
		}
		e := map[string]any{
			"type": typ,
			"path": f.Path,
			"oid":  f.OID,
			"size": f.Size,
		}
		if f.LFSOID != "" {
			e["lfs"] = map[string]any{"oid": f.LFSOID, "size": f.Size}
		}
		entries = append(entries, e)
	}
	writeJSON(w, entries)
}

// lookup resolves /{id}/{kind}/{rev}/{path} and /datasets/{id}/{kind}/{rev}/{path}.
func (s *Server) lookup(path, kind string) (File, bool) {
	var rest string
	switch {
	case strings.HasPrefix(path, "/datasets/"+s.cfg.ID+"/"+kind+"/"):
		rest = strings.TrimPrefix(path, "/datasets/"+s.cfg.ID+"/"+kind+"/")
	case strings.HasPrefix(path, "/"+s.cfg.ID+"/"+kind+"/"):
		rest = strings.TrimPrefix(path, "/"+s.cfg.ID+"/"+kind+"/")
	default:
		return File{}, false
	}
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return File{}, false
	}
	rev, file := rest[:slash], rest[slash+1:]
	for _, f := range s.cfg.Revisions[rev] {
		if f.Path == file {
			return f, true
		}
	}
	return File{}, false
}

// serveRaw handles /{id}/raw/{rev}/{path} and /datasets/{id}/raw/{rev}/{path}.
func (s *Server) serveRaw(w http.ResponseWriter, path string) {
	f, ok := s.lookup(path, "raw")
	if !ok {
		http.NotFound(w, nil)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	n, _ := w.Write(f.Content)
	s.countServed(path, n)
}

// serveResolve handles /{id}/resolve/{rev}/{path}: the resolved content
// (Git LFS objects included), with single-range support shaped by cfg.Range.
func (s *Server) serveResolve(w http.ResponseWriter, r *http.Request) {
	f, ok := s.lookup(r.URL.Path, "resolve")
	if !ok {
		http.NotFound(w, nil)
		return
	}
	content := f.Content
	size := int64(len(content))
	start, end, ranged := parseRange(r.Header.Get("Range"), size)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Accept-Ranges", "bytes")
	if !ranged || s.cfg.Range == RangeIgnore {
		if r.Header.Get("Range") != "" && !ranged && s.cfg.Range != RangeIgnore {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", size))
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.WriteHeader(http.StatusOK)
		n, _ := w.Write(content)
		s.countServed(r.URL.Path, n)
		return
	}
	body := content[start : end+1]
	total := size
	switch s.cfg.Range {
	case RangeTruncate:
		body = body[:len(body)/2]
	case RangeLieSize:
		total = size * 4
	case RangeOverlong:
		if end+1 < size {
			body = content[start:min(size, end+1+64)]
		} else {
			body = append(append([]byte(nil), body...), make([]byte, 64)...)
		}
	}
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, total))
	w.WriteHeader(http.StatusPartialContent)
	n, _ := w.Write(body)
	s.countServed(r.URL.Path, n)
}

// parseRange parses a single "bytes=a-b" range against size and clamps b to
// the last byte. Anything else (multi-range, suffix ranges) is unsupported.
func parseRange(h string, size int64) (start, end int64, ok bool) {
	spec, found := strings.CutPrefix(h, "bytes=")
	if !found || strings.Contains(spec, ",") {
		return 0, 0, false
	}
	a, b, found := strings.Cut(spec, "-")
	if !found || a == "" || b == "" {
		return 0, 0, false
	}
	start, err1 := strconv.ParseInt(a, 10, 64)
	end, err2 := strconv.ParseInt(b, 10, 64)
	if err1 != nil || err2 != nil || start < 0 || end < start || start >= size {
		return 0, 0, false
	}
	return start, min(end, size-1), true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
