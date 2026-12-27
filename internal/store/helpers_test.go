package store

// What only the tests ask of a Store.

// Update applies fn to the entry for an exact domain and persists the result.
func (s *Store) Update(key, host string, fn func(*Entry)) error {
	_, _, err := s.Edit(key, host, func(e *Entry) bool { fn(e); return false })
	return err
}

// ByEngine groups the network's domains by engine for rule-set generation;
// engine names not present in known fall back to def.
func (s *Store) ByEngine(key string, known []string, def string) map[string][]string {
	isKnown := map[string]bool{}
	for _, k := range known {
		isKnown[k] = true
	}
	out := map[string][]string{}
	for _, e := range s.List(key) {
		eng := e.Engine
		if !isKnown[eng] {
			eng = def
		}
		out[eng] = append(out[eng], e.Domain)
	}
	return out
}
