package dnsroute

import (
	"net/netip"

	"github.com/miekg/dns"
	"verqis.local/netkit/ech"
)

// blockedECHFront is the outer name every ECH configuration Cloudflare hands out carries.
// A Russian TSPU drops a hello with the ECH extension and this name towards Cloudflare's
// addresses, other fronts pass (Niere et al., FOCI 2025).
const blockedECHFront = "cloudflare-ech.com"

// withoutBlockedECH takes the configurations that front as [blockedECHFront] out of every
// HTTPS record of a response whose flows [exposed] says leave past the tunnel, and reports
// whether anything was taken. A browser told nothing about ECH writes the name in the open.
func withoutBlockedECH(response *dns.Msg, exposed func(hints []netip.Addr) bool) bool {
	if response == nil {
		return false
	}
	taken := false
	for _, section := range [][]dns.RR{response.Answer, response.Extra} {
		for _, record := range section {
			https, ok := record.(*dns.HTTPS)
			if !ok {
				continue
			}
			if dropBlockedECH(https, exposed) {
				taken = true
			}
		}
	}
	if taken {
		// A changed record reads as bogus to a validating stub, so the AD flag and the broken signature go.
		response.AuthenticatedData = false
		response.Answer = withoutHTTPSSignatures(response.Answer)
		response.Extra = withoutHTTPSSignatures(response.Extra)
	}
	return taken
}

// withoutHTTPSSignatures drops the RRSIG records covering HTTPS, whose data this package rewrote.
func withoutHTTPSSignatures(section []dns.RR) []dns.RR {
	kept := section[:0:0]
	for _, record := range section {
		if signature, ok := record.(*dns.RRSIG); ok && signature.TypeCovered == dns.TypeHTTPS {
			continue
		}
		kept = append(kept, record)
	}
	return kept
}

func dropBlockedECH(record *dns.HTTPS, exposed func(hints []netip.Addr) bool) bool {
	blocked := false
	for _, pair := range record.Value {
		if config, ok := pair.(*dns.SVCBECHConfig); ok && ech.FrontsAs(config.ECH, blockedECHFront) {
			blocked = true
		}
	}
	if !blocked || !exposed(hintsOf(record)) {
		return false
	}
	kept := record.Value[:0:0]
	emptied := false
	for _, pair := range record.Value {
		config, ok := pair.(*dns.SVCBECHConfig)
		if !ok {
			kept = append(kept, pair)
			continue
		}
		if rest := ech.Without(config.ECH, blockedECHFront); rest != nil {
			kept = append(kept, &dns.SVCBECHConfig{ECH: rest})
		} else {
			emptied = true
		}
	}
	record.Value = kept
	if emptied {
		dropMandatory(&record.SVCB, dns.SVCB_ECHCONFIG)
	}
	return true
}

// dropMandatory keeps a record valid once a key is gone: a client must ignore a
// record whose `mandatory` list names a key it does not carry.
func dropMandatory(record *dns.SVCB, key dns.SVCBKey) {
	for index, pair := range record.Value {
		mandatory, ok := pair.(*dns.SVCBMandatory)
		if !ok {
			continue
		}
		codes := mandatory.Code[:0:0]
		for _, code := range mandatory.Code {
			if code != key {
				codes = append(codes, code)
			}
		}
		if len(codes) == 0 {
			record.Value = append(record.Value[:index], record.Value[index+1:]...)
			return
		}
		mandatory.Code = codes
		return
	}
}
