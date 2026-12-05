package ariadne

// GraphMethod names the method a graph node stands for.
type GraphMethod struct {
	Class      string `json:"class"`
	Name       string `json:"name"`
	Descriptor string `json:"descriptor"`
}

// MethodCallers streams a hash-verified bundle's graph datasets and returns
// the reverse call graph at method level: for each method, the distinct other
// methods with a call edge into one of its nodes (any edge basis: static,
// virtual/CHA, init). Nodes of one method in several component instances
// collapse into one method; self-calls are dropped. It returns
// ErrNoGraphDatasets like LoadVerifiedGraph.
func MethodCallers(dir, analysisID string) (map[GraphMethod][]GraphMethod, error) {
	_, datasets, err := loadVerifiedIdentityDatasets(dir, analysisID)
	if err != nil {
		return nil, err
	}
	nodes := map[string]GraphMethod{}
	for _, ds := range datasets {
		if err := streamDatasetRecords(dir, ds.Path, func(r graphDatasetRecord) {
			if r.RecordType == "node" && r.NodeID != "" && r.Method != nil {
				nodes[r.NodeID] = GraphMethod{Class: r.Method.Class, Name: r.Method.Name, Descriptor: r.Method.Descriptor}
			}
		}); err != nil {
			return nil, err
		}
	}
	seen := map[[2]GraphMethod]bool{}
	out := map[GraphMethod][]GraphMethod{}
	for _, ds := range datasets {
		if err := streamDatasetRecords(dir, ds.Path, func(r graphDatasetRecord) {
			if r.RecordType != "edge" {
				return
			}
			to, ok1 := nodes[r.To]
			from, ok2 := nodes[r.From]
			if !ok1 || !ok2 || from == to || seen[[2]GraphMethod{from, to}] {
				return
			}
			seen[[2]GraphMethod{from, to}] = true
			out[to] = append(out[to], from)
		}); err != nil {
			return nil, err
		}
	}
	return out, nil
}
