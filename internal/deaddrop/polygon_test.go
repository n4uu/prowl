package deaddrop

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/n4uu/prowl/internal/source"
)

// abiString encodes s the way the contract returns it and logs it.
func abiString(s string) string {
	pad := (32 - len(s)%32) % 32
	return "0x" + fmt.Sprintf("%064x%064x", 32, len(s)) + hex.EncodeToString([]byte(s)) + strings.Repeat("00", pad)
}

func TestDecodeABIString(t *testing.T) {
	if got, err := DecodeABIString("0x"); err == nil {
		t.Fatalf("empty input decoded to %q", got)
	}
	// The team3 resolver's value since 28 September 2026.
	got, err := DecodeABIString(abiString("http://80.190.73.17:5000"))
	if err != nil || got != "http://80.190.73.17:5000" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := DecodeABIString("0x" + fmt.Sprintf("%064x%064x", 32, 400)); err == nil {
		t.Fatal("length past the end accepted")
	}
}

func TestKeyRoundTrip(t *testing.T) {
	const key = "61d64ce104c85a222cf9006b3087965"
	topic := "0x3631643634636531303463383561323232636639303036623330383739363500"
	if got := DecodeKey(topic); got != key {
		t.Fatalf("DecodeKey = %q", got)
	}
	if got := "0x" + EncodeKey(key); got != topic {
		t.Fatalf("EncodeKey = %s", got)
	}
	if got := DecodeKey("0x7465616d33" + strings.Repeat("0", 54)); got != "team3" {
		t.Fatalf("DecodeKey = %q", got)
	}
}

func TestDefangURL(t *testing.T) {
	if got := defangURL("http://80.190.73.17:5000"); got != "hxxp://80.190.73[.]17:5000" {
		t.Fatalf("got %s", got)
	}
}

func TestResolvers(t *testing.T) {
	const contract = "0x1a9700e5d74f64429594df53efcb6bc8c3936cb5"
	key := "0x" + EncodeKey("61d64ce104c85a222cf9006b3087965")
	label := "0x" + EncodeKey("team3")
	ev := func(block uint64, ts int64, topics []string, data string) map[string]any {
		return map[string]any{"address": contract, "topics": topics, "data": data, "blockNumber": fmt.Sprintf("0x%x", block),
			"blockTimestamp": fmt.Sprintf("0x%x", ts), "transactionHash": fmt.Sprintf("0x%064x", block), "logIndex": "0x0"}
	}
	logs := []map[string]any{
		ev(93964730, 1789652128, []string{topicOwnerChanged, "0x" + strings.Repeat("0", 64), "0x000000000000000000000000e9b2bb01cbde3b8447c57ad4e81627927c16732a"}, "0x"),
		ev(93964820, 1789652263, []string{topicUrlSet, key}, abiString("http://66.235.168.14:5000")),
		ev(93964826, 1789652272, []string{topicUrlSet, label}, abiString("http://66.235.168.14:5000")),
		ev(94588391, 1790587727, []string{topicUrlSet, key}, abiString("http://80.190.73.17:5000")),
		ev(94588396, 1790587734, []string{topicUrlSet, label}, abiString("http://80.190.73.17:5000")),
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.Unmarshal(b, &req)
		switch req.Method {
		case "eth_blockNumber":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":"0x%x"}`, 94600000)
		case "eth_getLogs":
			var f struct{ FromBlock, ToBlock string }
			_ = json.Unmarshal(req.Params[0], &f)
			if !bytes.Contains(req.Params[0], []byte(topicUrlSet)) || !bytes.Contains(req.Params[0], []byte(contract)) {
				t.Errorf("filter %s", req.Params[0])
			}
			lo, hi := hexUint(f.FromBlock), hexUint(f.ToBlock)
			if hi-lo >= logWindow {
				t.Errorf("window %d-%d too wide", lo, hi)
			}
			var in []map[string]any
			for _, l := range logs {
				if n := hexUint(l["blockNumber"].(string)); n >= lo && n <= hi {
					in = append(in, l)
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": in})
		case "eth_call":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":%q}`, abiString("http://80.190.73.17:5000"))
		case "eth_getTransactionCount":
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":"0x1e"}`)
		default:
			t.Errorf("unexpected rpc %s", b)
		}
	}))
	defer srv.Close()
	cfg := &Config{
		Name:             "test",
		PolygonResolvers: []Resolver{{Address: "0x1a9700E5D74f64429594dF53EFCb6bc8c3936CB5", Label: "team3", FromBlock: 93964730}},
		PolygonWallets:   []PolygonWallet{{Address: "0x62306bbaac0508d3be1647adeadc74ca43cacb41", KnownNonce: 26}},
	}
	w := &Watcher{C: source.NewClient(nil, false), E: Endpoints{PolygonRPC: srv.URL}, PolygonWorkers: 3}
	r := w.Run(context.Background(), cfg)
	if len(r.Resolvers) != 1 {
		t.Fatalf("resolvers = %+v", r.Resolvers)
	}
	x := r.Resolvers[0]
	if x.Error != "" {
		t.Fatal(x.Error)
	}
	if x.Owner != "0xe9b2bb01cbde3b8447c57ad4e81627927c16732a" || x.Created.Unix() != 1789652128 || len(x.Sets) != 4 {
		t.Fatalf("resolver = %+v", x)
	}
	if len(x.Keys) != 2 || x.Keys[0].Key != "61d64ce104c85a222cf9006b3087965" || x.Keys[1].Key != "team3" {
		t.Fatalf("keys = %+v", x.Keys)
	}
	k := x.Keys[0]
	if k.URL != "http://80.190.73.17:5000" || k.Live != k.URL || k.Changes != 1 || k.Since.Unix() != 1790587727 {
		t.Fatalf("key = %+v", k)
	}
	if strings.Join(x.Hosts, ",") != "66.235.168.14:5000,80.190.73.17:5000" {
		t.Fatalf("hosts = %v", x.Hosts)
	}
	if len(r.PolyWal) != 1 || r.PolyWal[0].Nonce != 30 || r.PolyWal[0].New != 4 {
		t.Fatalf("wallets = %+v", r.PolyWal)
	}
	// 64 windows of 10,000 blocks, plus head, two eth_calls and one nonce.
	if got := calls.Load(); got != 64+1+2+1 {
		t.Fatalf("%d rpc calls", got)
	}
	var out bytes.Buffer
	WriteText(&out, r)
	if !strings.Contains(out.String(), "hxxp://80.190.73[.]17:5000 since 2026-09-28 09:28, 1 change") {
		t.Fatalf("text output:\n%s", out.String())
	}
}

func TestLoadOttercandy(t *testing.T) {
	c, err := Load("ottercandy")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.PolygonResolvers) != 6 || len(c.PolygonWallets) != 3 {
		t.Fatalf("config = %+v", c)
	}
}

func abiStrings(a, b string) string {
	enc := func(s string) string {
		pad := (len(s) + 31) / 32 * 32
		return fmt.Sprintf("%064x", len(s)) + hex.EncodeToString(append([]byte(s), make([]byte, pad-len(s))...))
	}
	ea := enc(a)
	return "0x" + fmt.Sprintf("%064x%064x", 64, 64+len(ea)/2) + ea + enc(b)
}

func TestDecodeABIStrings(t *testing.T) {
	got, err := DecodeABIStrings(abiStrings("https://browse.older-codes1.beer", "https://browser.older-codes.beer"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "https://browse.older-codes1.beer" || got[1] != "https://browser.older-codes.beer" {
		t.Fatalf("got %q", got)
	}
	if _, err := DecodeABIStrings("0x00"); err == nil {
		t.Fatal("short data accepted")
	}
}

func TestResumeFrom(t *testing.T) {
	if got := resumeFrom(100, 500, nil); got != 501 {
		t.Fatalf("with scanned_to: %d", got)
	}
	// v0.3.0 reports carry no scanned_to: resume at the last write.
	if got := resumeFrom(100, 0, []uint64{150, 420, 300}); got != 420 {
		t.Fatalf("from writes: %d", got)
	}
	if got := resumeFrom(100, 0, nil); got != 100 {
		t.Fatalf("nothing known: %d", got)
	}
}

// fakePolygon answers the handful of methods the watcher uses, serving
// logs from a fixed list and counting the eth_getLogs windows asked for.
func fakePolygon(t *testing.T, head uint64, logs []map[string]any, call string) (*httptest.Server, *atomic.Int32) {
	var windows atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.Unmarshal(b, &req)
		switch req.Method {
		case "eth_blockNumber":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":"0x%x"}`, head)
		case "eth_getLogs":
			windows.Add(1)
			var f struct {
				Address            []string
				Topics             [][]string
				FromBlock, ToBlock string
			}
			_ = json.Unmarshal(req.Params[0], &f)
			lo, hi := hexUint(f.FromBlock), hexUint(f.ToBlock)
			var in []map[string]any
			for _, l := range logs {
				n := hexUint(l["blockNumber"].(string))
				topic := l["topics"].([]string)[0]
				if n < lo || n > hi || len(f.Topics) == 0 || !slices.Contains(f.Topics[0], topic) || (len(f.Address) > 0 && !slices.Contains(f.Address, l["address"].(string))) {
					continue
				}
				in = append(in, l)
			}
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": in})
		case "eth_call":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":%q}`, call)
		case "eth_getTransactionCount":
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":"0x1"}`)
		default:
			t.Errorf("unexpected rpc %s", b)
		}
	}))
	return srv, &windows
}

func TestResolversResumeFromPrev(t *testing.T) {
	const contract = "0x1a9700e5d74f64429594df53efcb6bc8c3936cb5"
	key := "0x" + EncodeKey("61d64ce104c85a222cf9006b3087965")
	ev := func(block uint64, url string) map[string]any {
		return map[string]any{"address": contract, "topics": []string{topicUrlSet, key}, "data": abiString(url), "blockNumber": fmt.Sprintf("0x%x", block),
			"blockTimestamp": fmt.Sprintf("0x%x", 1790000000+block-94000000), "transactionHash": fmt.Sprintf("0x%064x", block), "logIndex": "0x0"}
	}
	// The old write is in the previous report; only the new one is on chain
	// after the block that report reached.
	logs := []map[string]any{ev(94588391, "http://80.190.73.17:5000"), ev(94599000, "http://203.0.113.5:5000")}
	srv, windows := fakePolygon(t, 94600000, logs, abiString("http://203.0.113.5:5000"))
	defer srv.Close()
	prev := &Report{Resolvers: []ResolverReport{{Address: contract, Label: "team3", ScannedTo: 94590000,
		Sets: []URLSet{{Block: 94588391, Key: "61d64ce104c85a222cf9006b3087965", URL: "http://80.190.73.17:5000", Tx: fmt.Sprintf("0x%064x", 94588391)}}}}}
	cfg := &Config{Name: "test", PolygonResolvers: []Resolver{{Address: contract, Label: "team3", FromBlock: 93964730}}}
	w := &Watcher{C: source.NewClient(nil, false), E: Endpoints{PolygonRPC: srv.URL, PolygonFallback: srv.URL}, Prev: prev}
	r := w.Run(context.Background(), cfg)
	x := r.Resolvers[0]
	if x.Error != "" {
		t.Fatal(x.Error)
	}
	if n := windows.Load(); n != 1 {
		t.Fatalf("%d log windows, want 1 (resume after block 94590000)", n)
	}
	if len(x.Sets) != 2 || x.ScannedTo != 94600000 {
		t.Fatalf("sets %+v scanned_to %d", x.Sets, x.ScannedTo)
	}
	if k := x.Keys[0]; k.URL != "http://203.0.113.5:5000" || k.Changes != 1 {
		t.Fatalf("key %+v", k)
	}
}

func TestFeeds(t *testing.T) {
	const contract = "0xb6bc9e1d0b2fb96ab7c47e04cb0be477410bc1f2"
	const topic = "0x0e540ff014403c501655ba5fcd7f36ec5f6df99f851e513e7d6c4c93da112174"
	ev := func(block uint64, old, cur string) map[string]any {
		return map[string]any{"address": contract, "topics": []string{topic}, "data": abiStrings(old, cur), "blockNumber": fmt.Sprintf("0x%x", block),
			"blockTimestamp": fmt.Sprintf("0x%x", 1780000000+block-88000000), "transactionHash": fmt.Sprintf("0x%064x", block), "logIndex": "0x0"}
	}
	logs := []map[string]any{
		ev(88228801, "https://first.example", "https://second.example"),
		ev(88287707, "https://second.example", "https://third.example"),
		// another contract's event with the same topic must not leak in
		{"address": "0x0000000000000000000000000000000000000001", "topics": []string{topic}, "data": abiStrings("a", "b"), "blockNumber": "0x5423c00", "blockTimestamp": "0x1", "transactionHash": "0x01", "logIndex": "0x0"},
	}
	srv, windows := fakePolygon(t, 88300000, logs, abiString("https://third.example"))
	defer srv.Close()
	cfg := &Config{Name: "test", PolygonFeeds: []Feed{{Address: "0xB6bC9e1D0b2fB96Ab7C47E04Cb0BE477410bC1f2", Label: "panel", Topic: topic, Getter: "b68d1809", FromBlock: 88200000}}}
	w := &Watcher{C: source.NewClient(nil, false), E: Endpoints{PolygonRPC: srv.URL, PolygonFallback: srv.URL}}
	r := w.Run(context.Background(), cfg)
	f := r.Feeds[0]
	if f.Error != "" {
		t.Fatal(f.Error)
	}
	// Blocks 88,200,000 to 88,300,000 inclusive: ten full windows and one
	// of a single block.
	if n := windows.Load(); n != 11 {
		t.Fatalf("%d windows, want 11", n)
	}
	if len(f.Values) != 2 || f.Values[0].Previous != "https://first.example" || f.Current != "https://third.example" || f.Live != f.Current || f.ScannedTo != 88300000 {
		t.Fatalf("feed %+v", f)
	}
	// A second run from that report reads no history again.
	windows.Store(0)
	w.Prev = r
	r2 := w.Run(context.Background(), cfg)
	if n := windows.Load(); n != 0 || len(r2.Feeds[0].Values) != 2 {
		t.Fatalf("resume: %d windows, %d values", n, len(r2.Feeds[0].Values))
	}
}

func TestTopicScan(t *testing.T) {
	const topic = "0x0e540ff014403c501655ba5fcd7f36ec5f6df99f851e513e7d6c4c93da112174"
	ev := func(addr string, block uint64, old, cur string) map[string]any {
		return map[string]any{"address": addr, "topics": []string{topic}, "data": abiStrings(old, cur), "blockNumber": fmt.Sprintf("0x%x", block),
			"blockTimestamp": fmt.Sprintf("0x%x", 1780000000+block-88000000), "transactionHash": fmt.Sprintf("0x%064x", block), "logIndex": "0x0"}
	}
	const a, b = "0x00000000000000000000000000000000000000aa", "0x00000000000000000000000000000000000000bb"
	logs := []map[string]any{ev(a, 88010000, "https://one.example", "https://two.example"), ev(b, 88020000, "https://x.example", "https://y.example"),
		ev(a, 88030000, "https://two.example", "https://three.example"), ev(b, 88090000, "https://y.example", "https://z.example")}
	srv, windows := fakePolygon(t, 88100000, logs, "0x")
	defer srv.Close()
	w := &Watcher{C: source.NewClient(nil, false), E: Endpoints{PolygonRPC: srv.URL, PolygonFallback: srv.URL}}
	got, end, err := w.TopicScan(context.Background(), []string{strings.ToUpper(topic[:2]) + topic[2:]}, 88000000, 88050000)
	if err != nil {
		t.Fatal(err)
	}
	if end != 88050000 || windows.Load() != 6 {
		t.Fatalf("end %d, %d windows", end, windows.Load())
	}
	if len(got) != 2 || got[0].Address != a || got[0].Events != 2 || got[0].LastValues[1] != "https://three.example" || got[1].Events != 1 {
		t.Fatalf("got %+v", got)
	}
}
