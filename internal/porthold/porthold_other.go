//go:build !windows && !linux

package porthold

func holderOf(uint16) (Holder, bool) { return Holder{}, false }
