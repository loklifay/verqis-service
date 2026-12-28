package xray

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A core whose one outbound goes straight out.
const directDocument = `{
  "log": {"loglevel": "none"},
  "inbounds": [{"protocol": "socks", "listen": "0.0.0.0", "port": 10808}],
  "outbounds": [{"protocol": "freedom", "tag": "proxy"}]
}`

// The service carries the words to the window, not the error, whose text
// names servers.
func TestAnEntranceThatHangsUpSaysSoPageByPage(t *testing.T) {
	_, failures := ProbeAll(context.Background(), [][]byte{[]byte(`{"outbounds": [{"protocol": "blackhole"}]}`)},
		2*time.Second, 0, "", 0)

	if got := Silence(failures[0]); got != "name=closed address=closed" {
		t.Errorf("Silence = %q, want both pages closed by the entrance", got)
	}
}

// The page itself is asked in verqis.local/xrayprobe, here is what the service does around it.
func TestProbeAllNamesWhyEachDocumentWentUnasked(t *testing.T) {
	documents := [][]byte{
		[]byte(`outbounds`),
		[]byte(`{"log": {}}`),
		[]byte(`{"outbounds": [{"protocol": "freedom", "settings": {"domainStrategy": "nonsense"}}]}`),
		// Its inbound is taken out, so the probe listens on nothing.
		[]byte(`{
  "inbounds": [{"protocol": "socks", "listen": "127.0.0.1", "port": 10808}],
  "outbounds": [{"protocol": "blackhole"}]
}`),
	}

	_, failures := ProbeAll(context.Background(), documents, 2*time.Second, 0, "", 0)

	for index, want := range []error{ErrInvalidConfig, ErrInvalidConfig, ErrStartFailed, ErrNoAnswer} {
		if !errors.Is(failures[index], want) {
			t.Errorf("document %d answered %v, want %v", index, failures[index], want)
		}
	}
}
