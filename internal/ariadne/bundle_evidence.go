package ariadne

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	contract "github.com/tswierszcz/tekmerion/contracts/ariadne"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
)

// checkBundleEvidence binds copied records and roots to hash-verified datasets.
// Error envelopes do not claim graph facts and need no readable bundle.
func checkBundleEvidence(dir string, req *RequestHead, raw []byte) error {
	doc, err := validateResponseSchema(raw)
	if err != nil {
		return err
	}
	if doc["status"] == "error" {
		return nil
	}
	b, err := LoadBundle(dir)
	if err != nil {
		return err
	}
	if b.AnalysisID != req.AnalysisID || sha256Of(b.RawIdentity) != b.AnalysisID {
		return fmt.Errorf("bundle identity hash/analysis mismatch")
	}
	var identity struct {
		Provenance map[string]any  `json:"provenance"`
		Datasets   []bundleDataset `json:"datasets"`
	}
	if err := json.Unmarshal(b.RawIdentity, &identity); err != nil {
		return err
	}
	if !reflect.DeepEqual(doc["provenance"], identity.Provenance) {
		return fmt.Errorf("response provenance differs from bundle")
	}
	vb, err := verifiedDatasets(dir, b.AnalysisID, identity.Datasets)
	if err != nil {
		return err
	}
	roots, gapCount := vb.roots, vb.gapCount
	field := "evidence"
	if doc["operation"] != "reachability" {
		field = "records"
	}
	for _, v := range array(doc[field]) {
		r := object(v)
		key, err := recordKey(r)
		if err != nil {
			return err
		}
		diskRec, err := vb.readRecord(dir, key)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(r, diskRec) {
			return fmt.Errorf("response record %s differs from frozen bundle", key)
		}
	}
	if doc["operation"] == "reachability" {
		if req.Roots.Selection == "subset" {
			for _, id := range req.Roots.NodeIDs {
				if !roots[id] {
					return fmt.Errorf("requested root is outside bundle")
				}
			}
		}
		for i, v := range array(doc["results"]) {
			r := object(v)
			if number(object(r["model"])["global_gap_count"]) != gapCount {
				return fmt.Errorf("global gap count differs from bundle")
			}
			for _, id := range array(r["matched_node_ids"]) {
				node, err := vb.readRecord(dir, "node:"+id.(string))
				if err != nil {
					return err
				}
				if node == nil {
					return fmt.Errorf("matched node is outside bundle")
				}
				method, ok := node["method"].(map[string]any)
				if !ok {
					return fmt.Errorf("matched node has no method identity")
				}
				target := req.Targets[i]
				if target.MethodID != "" && method["method_id"] != target.MethodID {
					return fmt.Errorf("matched method differs from requested identity")
				}
				for field, value := range target.Selector {
					if method[field] != value {
						return fmt.Errorf("matched method differs from requested selector %s", field)
					}
				}
			}
			for _, e := range array(r["entries"]) {
				if !roots[object(e)["root_node_id"]] {
					return fmt.Errorf("witness root is outside bundle")
				}
			}
		}
	}
	return nil
}

// bundleDataset is one dataset entry of a bundle's identity.
type bundleDataset struct {
	Path  string `json:"path"`
	SHA   string `json:"sha256"`
	Size  int64  `json:"size_bytes"`
	Count int    `json:"record_count"`
}

type recordLoc struct {
	path string
	off  int64
	size int
}

// verifiedBundle is a bundle's datasets after schema, uniqueness, count and
// graph checks: compact byte-offset pointers into hash-verified dataset files
// avoid retaining multi-gigabyte map[string]any heaps for large Spring/JVM
// call-graph bundles.
type verifiedBundle struct {
	locs     map[string]recordLoc
	roots    map[any]bool
	gapCount int64
}

func (vb *verifiedBundle) readRecord(dir, key string) (map[string]any, error) {
	loc, ok := vb.locs[key]
	if !ok {
		return nil, nil
	}
	f, err := openBundleMember(dir, loc.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, loc.size)
	if _, err := io.ReadFull(io.NewSectionReader(f, loc.off, int64(loc.size)), buf); err != nil {
		return nil, err
	}
	v, err := parseUniqueJSON(buf)
	if err != nil {
		return nil, err
	}
	r, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("bundle record must be object")
	}
	return r, nil
}

// verifiedCache keeps each verified bundle for the life of the process, keyed
// by directory and analysis id. The id is the hash of the identity document,
// which lists every dataset's hash, so a cached entry is reused only after
// every dataset file on disk has been hashed again on this call and matched
// the identity: the files are re-verified per response, while the expensive
// per-record schema and graph checks run once per bundle instead of once per
// query.
var verifiedCache = struct {
	sync.Mutex
	m map[string]*verifiedBundle
}{m: map[string]*verifiedBundle{}}

type edgeCallRecord struct {
	RecordType string `json:"record_type"`
	EdgeID     string `json:"edge_id"`
	CallID     string `json:"call_id"`
	From       string `json:"from"`
	To         string `json:"to"`
	Site       *struct {
		CallerNodeID string `json:"caller_node_id"`
	} `json:"site"`
	Sites []struct {
		CallerNodeID string `json:"caller_node_id"`
	} `json:"sites"`
	TargetNodeIDs []string `json:"target_node_ids"`
}

// verifiedDatasets streams and hash-checks every dataset, then returns the
// verified bundle index, from the cache when this bundle was verified before.
func verifiedDatasets(dir, analysisID string, datasets []bundleDataset) (*verifiedBundle, error) {
	paths := map[string]bool{}
	for _, dataset := range datasets {
		if paths[dataset.Path] {
			return nil, fmt.Errorf("duplicate bundle dataset")
		}
		paths[dataset.Path] = true
		size, sha, endsLF, err := hashBundleMember(dir, dataset.Path)
		if err != nil {
			return nil, err
		}
		if size != dataset.Size || sha != dataset.SHA {
			return nil, fmt.Errorf("bundle dataset %s hash/size mismatch", dataset.Path)
		}
		// An empty dataset holds zero records (Ariadne writes one, e.g. a
		// gaps.jsonl for a library with no gaps, and its own reader accepts
		// it); the record count is still checked below.
		if size > 0 && !endsLF {
			return nil, fmt.Errorf("bundle dataset must end in LF")
		}
	}
	key := analysisID
	if abs, err := filepath.Abs(dir); err == nil {
		key = abs + "\x00" + analysisID
	}
	verifiedCache.Lock()
	vb := verifiedCache.m[key]
	verifiedCache.Unlock()
	if vb != nil {
		return vb, nil
	}
	var schema map[string]any
	if err := json.Unmarshal(contract.Schema, &schema); err != nil {
		return nil, err
	}
	defs := schema["$defs"].(map[string]any)
	recordSchema := defs["Record"].(map[string]any)
	vb = &verifiedBundle{locs: map[string]recordLoc{}, roots: map[any]bool{}}
	small := map[string]map[string]any{}
	deferred := make([]bool, len(datasets))

	for i, dataset := range datasets {
		f, err := openBundleMember(dir, dataset.Path)
		if err != nil {
			return nil, err
		}
		br := bufio.NewReaderSize(f, 256*1024)
		var off int64
		count := 0
		for {
			line, readErr := br.ReadBytes('\n')
			if len(line) == 0 && readErr == io.EOF {
				break
			}
			if readErr != nil && readErr != io.EOF {
				f.Close()
				return nil, readErr
			}
			trimmed := line
			if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\n' {
				trimmed = trimmed[:len(trimmed)-1]
			}
			if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\r' {
				trimmed = trimmed[:len(trimmed)-1]
			}
			v, err := parseUniqueJSON(trimmed)
			if err != nil {
				f.Close()
				return nil, err
			}
			r, ok := v.(map[string]any)
			if !ok {
				f.Close()
				return nil, fmt.Errorf("bundle record must be object")
			}
			if err := schemaValue(recordSchema, r, defs, fmt.Sprintf("bundle %s record %d", dataset.Path, count+1)); err != nil {
				f.Close()
				return nil, err
			}
			recKey, err := recordKey(r)
			if err != nil {
				f.Close()
				return nil, err
			}
			if _, exists := vb.locs[recKey]; exists {
				f.Close()
				return nil, fmt.Errorf("duplicate bundle record %s", recKey)
			}
			vb.locs[recKey] = recordLoc{path: dataset.Path, off: off, size: len(trimmed)}
			switch r["record_type"] {
			case "edge", "call":
				deferred[i] = true
			default:
				small[recKey] = r
				if r["record_type"] == "gap" {
					vb.gapCount++
				}
				if r["record_type"] == "root" {
					vb.roots[r["node_id"]] = true
				}
			}
			off += int64(len(line))
			count++
			if readErr == io.EOF {
				break
			}
		}
		f.Close()
		if count != dataset.Count {
			return nil, fmt.Errorf("bundle dataset record count mismatch")
		}
	}
	if err := checkBundleGraph(small); err != nil {
		return nil, err
	}
	nodeIDs := map[string]bool{}
	for k := range small {
		if strings.HasPrefix(k, "node:") {
			nodeIDs[strings.TrimPrefix(k, "node:")] = true
		}
	}
	small = nil

	for i, dataset := range datasets {
		if !deferred[i] {
			continue
		}
		f, err := openBundleMember(dir, dataset.Path)
		if err != nil {
			return nil, err
		}
		br := bufio.NewReaderSize(f, 256*1024)
		for {
			line, readErr := br.ReadBytes('\n')
			if len(line) == 0 && readErr == io.EOF {
				break
			}
			if readErr != nil && readErr != io.EOF {
				f.Close()
				return nil, readErr
			}
			var rec edgeCallRecord
			if err := json.Unmarshal(line, &rec); err != nil {
				f.Close()
				return nil, err
			}
			switch rec.RecordType {
			case "edge":
				if !nodeIDs[rec.From] || !nodeIDs[rec.To] {
					f.Close()
					return nil, fmt.Errorf("bundle graph edge:%s: unknown edge endpoint", rec.EdgeID)
				}
				for _, site := range rec.Sites {
					if site.CallerNodeID != rec.From {
						f.Close()
						return nil, fmt.Errorf("bundle graph edge:%s: edge site differs from edge caller", rec.EdgeID)
					}
				}
			case "call":
				if rec.Site != nil && !nodeIDs[rec.Site.CallerNodeID] {
					f.Close()
					return nil, fmt.Errorf("bundle graph call:%s: unknown site caller", rec.CallID)
				}
				for _, id := range rec.TargetNodeIDs {
					if !nodeIDs[id] {
						f.Close()
						return nil, fmt.Errorf("bundle graph call:%s: unknown call target", rec.CallID)
					}
				}
			}
			if readErr == io.EOF {
				break
			}
		}
		f.Close()
	}

	verifiedCache.Lock()
	verifiedCache.m[key] = vb
	verifiedCache.Unlock()
	return vb, nil
}

func recordKey(r map[string]any) (string, error) {
	fields := map[string]string{"node": "node_id", "edge": "edge_id", "root": "root_id", "gap": "gap_id", "class": "class_id", "component": "instance_id", "call": "call_id"}
	kind, ok := r["record_type"].(string)
	if !ok || fields[kind] == "" {
		return "", fmt.Errorf("unknown bundle record type")
	}
	id, ok := r[fields[kind]].(string)
	if !ok || id == "" {
		return "", fmt.Errorf("missing bundle record identity")
	}
	return kind + ":" + id, nil
}

func openBundleMember(dir, rel string) (*os.File, error) {
	if rel == "" || filepath.IsAbs(rel) || filepath.Clean(rel) != rel || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("unsafe bundle member %q", rel)
	}
	current := dir
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("symlink bundle member %q", rel)
		}
	}
	info, err := os.Stat(current)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("bundle member is not a regular file")
	}
	return os.Open(current)
}

func hashBundleMember(dir, rel string) (int64, string, bool, error) {
	f, err := openBundleMember(dir, rel)
	if err != nil {
		return 0, "", false, err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 64*1024)
	var size int64
	var last byte
	for {
		n, err := f.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
			size += int64(n)
			last = buf[n-1]
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, "", false, err
		}
	}
	return size, "sha256:" + hex.EncodeToString(h.Sum(nil)), size > 0 && last == '\n', nil
}

func readBundleMember(dir, rel string) ([]byte, error) {
	f, err := openBundleMember(dir, rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}
