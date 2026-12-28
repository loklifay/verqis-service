package tunnel

// Linux keeps no list of networks an adapter could pile up in.
var forgetOwnNetworks func() (int, error)
