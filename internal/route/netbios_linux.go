package route

// DisableNetBIOS has nothing to do: Linux asks no NetBIOS name service of an
// interface.
func DisableNetBIOS(uint64) error { return nil }
