package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"

	"verqis-service/internal/rpc"
	"verqis.local/netkit/rulelist"
)

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestATableSentInPiecesIsTakenWhole(t *testing.T) {
	var held uploads
	owner := context.Background()
	table := []byte("geoip table in three pieces")

	id, err := held.begin(owner, int64(len(table)))
	if err != nil {
		t.Fatal(err)
	}
	for offset := 0; offset < len(table); offset += 10 {
		end := min(offset+10, len(table))
		if err := held.chunk(owner, id, int64(offset), table[offset:end]); err != nil {
			t.Fatalf("the piece at %d: %v", offset, err)
		}
	}
	if err := held.commit(owner, id, digestOf(table)); err != nil {
		t.Fatal(err)
	}
	got, release, err := held.claim(owner, id)
	if err != nil || !bytes.Equal(got[0].Content(), table) {
		t.Fatalf("took %v, %v", got, err)
	}
	release()
	if _, _, err := held.claim(owner, id); !errors.Is(err, errUploadUnknown) {
		t.Errorf("a second take answered %v", err)
	}
}

func TestAPieceOutOfOrderIsRefused(t *testing.T) {
	var held uploads
	owner := context.Background()
	id, _ := held.begin(owner, 8)

	if err := held.chunk(owner, id, 4, []byte("late")); !errors.Is(err, errUploadOrder) {
		t.Errorf("a piece past a gap answered %v", err)
	}
	_ = held.chunk(owner, id, 0, []byte("four"))
	if err := held.chunk(owner, id, 4, []byte("too long")); !errors.Is(err, errUploadOrder) {
		t.Errorf("a piece past the declared size answered %v", err)
	}
}

func TestAnUploadWhoseBytesDoNotMatchTheirDigestIsDropped(t *testing.T) {
	var held uploads
	owner := context.Background()
	id, _ := held.begin(owner, 4)
	_ = held.chunk(owner, id, 0, []byte("four"))

	if err := held.commit(owner, id, digestOf([]byte("else"))); !errors.Is(err, errUploadDigest) {
		t.Fatalf("a wrong digest answered %v", err)
	}
	if _, _, err := held.claim(owner, id); !errors.Is(err, errUploadUnknown) {
		t.Errorf("the refused upload was still there: %v", err)
	}
	if held.reserved != 0 {
		t.Errorf("%d bytes still reserved", held.reserved)
	}
}

func TestACommittedUploadIsNamedByItsOwnDigestAndTakesNoMorePieces(t *testing.T) {
	var held uploads
	owner := context.Background()
	id, _ := held.begin(owner, 4)
	_ = held.chunk(owner, id, 0, []byte("four"))
	stated := strings.ToUpper(digestOf([]byte("four")))

	if err := held.commit(owner, id, stated); err != nil {
		t.Fatalf("a digest in capitals answered %v", err)
	}
	if err := held.chunk(owner, id, 4, nil); !errors.Is(err, errUploadOrder) {
		t.Errorf("a piece after the commit answered %v", err)
	}

	got, release, err := held.claim(owner, id)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if got[0].Digest() != digestOf([]byte("four")) || !bytes.Equal(got[0].Content(), []byte("four")) {
		t.Errorf("took %q under %s", got[0].Content(), got[0].Digest())
	}
}

func TestAnUploadCannotBeTakenBeforeItIsCommitted(t *testing.T) {
	var held uploads
	owner := context.Background()
	id, _ := held.begin(owner, 4)
	_ = held.chunk(owner, id, 0, []byte("four"))

	if _, _, err := held.claim(owner, id); !errors.Is(err, errUploadOrder) {
		t.Errorf("an uncommitted take answered %v", err)
	}
}

func TestAnotherConnectionCannotTouchAnUpload(t *testing.T) {
	var held uploads
	id, _ := held.begin(context.Background(), 4)
	stranger, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := held.chunk(stranger, id, 0, []byte("four")); !errors.Is(err, errUploadUnknown) {
		t.Errorf("a stranger's piece answered %v", err)
	}
}

func TestAConnectionGoneMidwayLeavesNothingHeld(t *testing.T) {
	var held uploads
	owner, hangUp := context.WithCancel(context.Background())
	id, _ := held.begin(owner, 8)
	_ = held.chunk(owner, id, 0, []byte("half"))

	hangUp()

	deadline := time.Now().Add(5 * time.Second)
	for {
		held.mutex.Lock()
		reserved, left := held.reserved, len(held.held)
		held.mutex.Unlock()
		if reserved == 0 && left == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d uploads and %d bytes outlived their connection", left, reserved)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestUploadsPastTheCeilingAreRefused(t *testing.T) {
	var held uploads
	owner := context.Background()

	if _, err := held.begin(owner, rpc.MaxUploadBytes+1); !errors.Is(err, errUploadTooLarge) {
		t.Errorf("one past the ceiling answered %v", err)
	}
	for range uploadsHeldCeiling / rpc.MaxUploadBytes {
		if _, err := held.begin(owner, rpc.MaxUploadBytes); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := held.begin(owner, 1); !errors.Is(err, errUploadTooLarge) {
		t.Errorf("one more byte than every client together may hold answered %v", err)
	}
}

func TestAnInstalledTableHoldsItsReservationUntilItIsReleased(t *testing.T) {
	var held uploads
	owner := context.Background()
	id, _ := held.begin(owner, 4)
	_ = held.chunk(owner, id, 0, []byte("four"))
	_ = held.commit(owner, id, digestOf([]byte("four")))

	tables, release, err := held.claim(owner, id)
	if err != nil || !bytes.Equal(tables[0].Content(), []byte("four")) {
		t.Fatalf("claimed %v, %v", tables, err)
	}
	if held.reserved != 4 {
		t.Errorf("%d bytes reserved while the table is being installed, want 4", held.reserved)
	}
	release()
	release()
	if held.reserved != 0 {
		t.Errorf("%d bytes still reserved once the install ended", held.reserved)
	}
}

func TestAPairIsClaimedOnlyWhenBothHalvesAreCommitted(t *testing.T) {
	var held uploads
	owner := context.Background()
	whole, _ := held.begin(owner, 4)
	_ = held.chunk(owner, whole, 0, []byte("four"))
	_ = held.commit(owner, whole, digestOf([]byte("four")))
	half, _ := held.begin(owner, 4)

	if _, _, err := held.claim(owner, whole, half); !errors.Is(err, errUploadOrder) {
		t.Fatalf("a pair with an uncommitted half answered %v", err)
	}
	if _, release, err := held.claim(owner, whole); err != nil {
		t.Errorf("the committed half was lost with the refused pair: %v", err)
	} else {
		release()
	}
	_ = held.chunk(owner, half, 0, []byte("half"))
	_ = held.commit(owner, half, digestOf([]byte("half")))
	if _, _, err := held.claim(owner, half, half); !errors.Is(err, errUploadUnknown) {
		t.Errorf("one upload named twice answered %v", err)
	}
}

// geoCall sends one request over [client] and answers its result or error.
func geoCall(t *testing.T, lines *bufio.Reader, client net.Conn, method string, params any) (json.RawMessage, *rpc.Error) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(append(body, '\n')); err != nil {
		t.Fatalf("%s was not sent: %v", method, err)
	}
	line, err := lines.ReadBytes('\n')
	if err != nil {
		t.Fatalf("%s was not answered: %v", method, err)
	}
	var response rpc.Response
	if err := json.Unmarshal(line, &response); err != nil {
		t.Fatalf("unreadable answer %q: %v", line, err)
	}
	return response.Result, response.Error
}

func geoUpload(t *testing.T, lines *bufio.Reader, client net.Conn, table []byte) int64 {
	t.Helper()
	begun, failure := geoCall(t, lines, client, rpc.MethodGeoUploadBegin, rpc.GeoUploadBeginParams{Size: int64(len(table))})
	if failure != nil {
		t.Fatalf("an upload of %d bytes was refused: %+v", len(table), failure)
	}
	var upload rpc.GeoUploadBeginResult
	_ = json.Unmarshal(begun, &upload)
	if len(table) > 0 {
		if _, failure := geoCall(t, lines, client, rpc.MethodGeoUploadChunk, rpc.GeoUploadChunkParams{Upload: upload.Upload, Data: table}); failure != nil {
			t.Fatalf("the piece was refused: %+v", failure)
		}
	}
	if _, failure := geoCall(t, lines, client, rpc.MethodGeoUploadCommit, rpc.GeoUploadCommitParams{Upload: upload.Upload, Sha256: digestOf(table)}); failure != nil {
		t.Fatalf("the upload was not committed: %+v", failure)
	}
	return upload.Upload
}

func geoService(t *testing.T) (*bufio.Reader, net.Conn) {
	t.Helper()
	root := t.TempDir()
	directory, extra, lists := geoDirectory, geoExtraDirectory, ruleListDirectory
	geoDirectory = func() (string, bool) { return filepath.Join(root, "geo"), true }
	geoExtraDirectory = func() (string, bool) { return filepath.Join(root, "geo-provider"), true }
	ruleListDirectory = func() (string, bool) { return filepath.Join(root, "rule-lists"), true }
	t.Cleanup(func() { geoDirectory, geoExtraDirectory, ruleListDirectory = directory, extra, lists })
	server := rpc.NewServer()
	register(server, nil, nil)
	client, service := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go server.Serve(service)
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	return bufio.NewReader(client), client
}

// A download whose rules name no category, or no country, cuts that half to
// nothing, and the pair still goes over whole.
func TestAPairWithAnEmptyHalfIsInstalledOverTheService(t *testing.T) {
	countries, err := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "RU"}}})
	if err != nil {
		t.Fatal(err)
	}
	categories, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "ADS"}}})
	if err != nil {
		t.Fatal(err)
	}
	for name, pair := range map[string][2][]byte{
		"no category": {countries, nil},
		"no country":  {nil, categories},
	} {
		t.Run(name, func(t *testing.T) {
			lines, client := geoService(t)
			geoip := geoUpload(t, lines, client, pair[0])
			geosite := geoUpload(t, lines, client, pair[1])
			if _, failure := geoCall(t, lines, client, rpc.MethodGeoInstall, rpc.GeoTablesParams{Geoip: geoip, Geosite: geosite}); failure != nil {
				t.Fatalf("the pair was refused: %+v", failure)
			}
			status, _ := geoCall(t, lines, client, rpc.MethodGeoStatus, nil)
			var held rpc.GeoTablesResult
			_ = json.Unmarshal(status, &held)
			if held.Geoip != digestOf(pair[0]) || held.Geosite != digestOf(pair[1]) {
				t.Errorf("held %+v", held)
			}
		})
	}
}

func TestAnEmptyProviderTableIsStillRefused(t *testing.T) {
	lines, client := geoService(t)
	upload := geoUpload(t, lines, client, nil)

	_, failure := geoCall(t, lines, client, rpc.MethodGeoExtraInstall, rpc.GeoExtraInstallParams{Kind: "geoip", Upload: upload})
	if failure == nil || failure.Code != rpc.CodeGeoTables {
		t.Errorf("an empty provider table answered %+v", failure)
	}
}

func TestARuleListIsInstalledOverTheServiceUnderItsDigest(t *testing.T) {
	lines, client := geoService(t)
	list := rulelist.Encode([]string{"video.example"}, []string{"cdn.example"})
	upload := geoUpload(t, lines, client, list)

	installed, failure := geoCall(t, lines, client, rpc.MethodRuleListsInstall, rpc.RuleListInstallParams{Upload: upload})
	if failure != nil {
		t.Fatalf("the list was refused: %+v", failure)
	}
	var result rpc.RuleListInstallResult
	_ = json.Unmarshal(installed, &result)
	if result.Digest != digestOf(list) {
		t.Errorf("digest = %s, want the SHA-256 of the list", result.Digest)
	}
	status, _ := geoCall(t, lines, client, rpc.MethodRuleListsStatus, nil)
	var held rpc.RuleListsResult
	_ = json.Unmarshal(status, &held)
	if len(held.Digests) != 1 || held.Digests[0] != result.Digest {
		t.Errorf("held %+v", held)
	}
}

func TestWhatIsNotARuleListIsRefusedOverTheService(t *testing.T) {
	lines, client := geoService(t)
	upload := geoUpload(t, lines, client, []byte("=video.example\n"))

	_, failure := geoCall(t, lines, client, rpc.MethodRuleListsInstall, rpc.RuleListInstallParams{Upload: upload})
	if failure == nil || failure.Code != rpc.CodeGeoTables {
		t.Errorf("a malformed list answered %+v", failure)
	}
	status, _ := geoCall(t, lines, client, rpc.MethodRuleListsStatus, nil)
	if !bytes.Equal(status, []byte(`{"digests":[]}`)) {
		t.Errorf("status = %s, want no list", status)
	}
}

func TestAnUploadWhoseParamsDoNotReadIsRefusedAsInvalidParams(t *testing.T) {
	lines, client := geoService(t)

	for _, method := range []string{
		rpc.MethodGeoUploadBegin, rpc.MethodGeoUploadChunk, rpc.MethodGeoUploadCommit, rpc.MethodGeoInstall,
		rpc.MethodGeoExtraInstall, rpc.MethodGeoExtraRetain, rpc.MethodRuleListsInstall, rpc.MethodRuleListsRetain,
	} {
		if _, failure := geoCall(t, lines, client, method, 5); failure == nil || failure.Code != rpc.CodeInvalidParams {
			t.Errorf("%s answered %+v, want invalid params", method, failure)
		}
	}
}
