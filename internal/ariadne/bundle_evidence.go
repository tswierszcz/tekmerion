package ariadne

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	contract "github.com/tswierszcz/tekmerion/contracts/ariadne"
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
	records, roots, gapCount := vb.records, vb.roots, vb.gapCount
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
		if !reflect.DeepEqual(r, records[key]) {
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
				node := records["node:"+id.(string)]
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

// verifiedBundle is a bundle's datasets after schema, uniqueness, count and
// graph checks: the frozen records a response is compared against.
type verifiedBundle struct {
	records  map[string]map[string]any
	roots    map[any]bool
	gapCount int64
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

// verifiedDatasets reads and hash-checks every dataset, then returns the
// verified records, from the cache when this bundle was verified before.
func verifiedDatasets(dir, analysisID string, datasets []bundleDataset) (*verifiedBundle, error) {
	paths := map[string]bool{}
	data := make([][]byte, len(datasets))
	for i, dataset := range datasets {
		if paths[dataset.Path] {
			return nil, fmt.Errorf("duplicate bundle dataset")
		}
		paths[dataset.Path] = true
		raw, err := readBundleMember(dir, dataset.Path)
		if err != nil {
			return nil, err
		}
		if int64(len(raw)) != dataset.Size || sha256Of(raw) != dataset.SHA {
			return nil, fmt.Errorf("bundle dataset %s hash/size mismatch", dataset.Path)
		}
		data[i] = raw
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
	vb = &verifiedBundle{records: map[string]map[string]any{}, roots: map[any]bool{}}
	for i, dataset := range datasets {
		raw := data[i]
		if len(raw) == 0 || raw[len(raw)-1] != '\n' {
			return nil, fmt.Errorf("bundle dataset must end in LF")
		}
		scanner := bufio.NewScanner(bytes.NewReader(raw))
		scanner.Buffer(make([]byte, 4096), 64*1024*1024)
		count := 0
		for scanner.Scan() {
			v, err := parseUniqueJSON(scanner.Bytes())
			if err != nil {
				return nil, err
			}
			r, ok := v.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("bundle record must be object")
			}
			if err := schemaValue(defs["Record"].(map[string]any), r, defs, fmt.Sprintf("bundle %s record %d", dataset.Path, count+1)); err != nil {
				return nil, err
			}
			key, err := recordKey(r)
			if err != nil {
				return nil, err
			}
			if vb.records[key] != nil {
				return nil, fmt.Errorf("duplicate bundle record %s", key)
			}
			vb.records[key] = r
			if r["record_type"] == "gap" {
				vb.gapCount++
			}
			if r["record_type"] == "root" {
				vb.roots[r["node_id"]] = true
			}
			count++
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
		if count != dataset.Count {
			return nil, fmt.Errorf("bundle dataset record count mismatch")
		}
	}
	if err := checkBundleGraph(vb.records); err != nil {
		return nil, err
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

func readBundleMember(dir, rel string) ([]byte, error) {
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
	return os.ReadFile(current)
}
