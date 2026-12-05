package sandboxpolicy

// Admits reports whether a pod-gate write at s applies over the last write
// at last (see Seq): a tightening (a new mark, Audit to Strict, a plan
// change) with a newer or equal sequence, a loosening (Strict to Audit, a
// removal) only with a newer one. An equal sequence can hide newer informer
// data (the cache updates before the hint bumps the epoch), so it never
// loosens, and it never changes the policy set either (sameSet false: the
// write's policies are not the record's; owner batch 16, Copilot #1165
// 4799124574): two classifications at one sequence may have read different
// informer data, and the older read must not replace the newer one. The
// refused write is retried by its caller at the next sequence (a refresh,
// a reclassification). An incomparable sequence is not newer in either
// direction.
func (s Seq) Admits(last Seq, loosen, sameSet bool) bool {
	switch s.Compare(last) {
	case SeqNewer:
		return true
	case SeqEqual:
		return !loosen && sameSet
	}
	return false
}
