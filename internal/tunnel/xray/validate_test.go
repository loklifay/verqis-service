package xray

import (
	"errors"
	"testing"
)

func TestValidateTakesADocumentTheCoreBuilds(t *testing.T) {
	rejection, err := Validate([]byte(directDocument))
	if err != nil {
		t.Fatalf("error = %v", err)
	}
	if rejection != nil {
		t.Fatalf("rejected %+v, want nothing", *rejection)
	}
}

func TestValidateNamesThePartTheCoreRefuses(t *testing.T) {
	for name, test := range map[string]struct {
		document string
		want     Rejection
	}{
		"an outbound setting of the wrong type": {
			document: `{"outbounds": [
				{"protocol": "freedom", "tag": "direct"},
				{"protocol": "freedom", "tag": "proxy", "settings": {"redirect": 5}}
			]}`,
			want: Rejection{Section: "outbounds", Tag: "proxy"},
		},
		"a routing rule with a port that is not one": {
			document: `{
				"outbounds": [{"protocol": "freedom", "tag": "proxy"}],
				"routing": {"rules": [{"port": "https", "outboundTag": "proxy"}]}
			}`,
			want: Rejection{Section: "routing"},
		},
		"a section of the wrong type": {
			document: `{
				"outbounds": [{"protocol": "freedom", "tag": "proxy"}],
				"policy": {"levels": "none"}
			}`,
			want: Rejection{Section: "policy"},
		},
		"outbounds that are not a list": {
			document: `{"outbounds": {"protocol": "freedom"}}`,
			want:     Rejection{Section: "outbounds"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			rejection, err := Validate([]byte(test.document))
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			if rejection == nil {
				t.Fatal("taken, want a rejection")
			}
			if rejection.Section != test.want.Section || rejection.Tag != test.want.Tag {
				t.Errorf("rejected %q/%q, want %q/%q", rejection.Section, rejection.Tag, test.want.Section, test.want.Tag)
			}
			if rejection.Message == "" {
				t.Error("the core's words were lost")
			}
		})
	}
}

func TestValidateIgnoresTheInboundsASessionReplaces(t *testing.T) {
	rejection, err := Validate([]byte(`{
		"inbounds": [{"protocol": "socks", "port": "not a port"}],
		"outbounds": [{"protocol": "freedom", "tag": "proxy"}]
	}`))
	if err != nil {
		t.Fatalf("error = %v", err)
	}
	if rejection != nil {
		t.Fatalf("rejected %+v, want nothing", *rejection)
	}
}

func TestValidateRefusesTextThatIsNotADocument(t *testing.T) {
	if _, err := Validate([]byte(`outbounds`)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("error = %v, want %v", err, ErrInvalidConfig)
	}
}
