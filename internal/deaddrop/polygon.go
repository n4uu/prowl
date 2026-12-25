package deaddrop

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/n4uu/prowl/internal/source"
)

// The resolver contracts behind the October 2026 fake-interview loaders
// are a minimal key-value store: set(bytes32,string) writes a URL under a
// key and emits UrlSet(bytes32 indexed key, string url); get(bytes32)
// returns it. The loaders call get() with a 31-character hex key.
const (
	topicUrlSet       = "0xe5b8d19abad406d94b3e8658eff0e449791fa10065804843bb1af1e3d86d75f6"
	topicOwnerChanged = "0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0"
	selectorGet       = "0x8eaa6ac0"
	// Public Polygon gateways cap eth_getLogs at 10,000 blocks per call.
	logWindow = 10000
)

// Resolver is a contract the loaders read their C2 from.
type Resolver struct {
	Address   string `yaml:"address"`
	Label     string `yaml:"label"`
	FromBlock uint64 `yaml:"from_block"`
}

// PolygonWallet is an operator wallet whose nonce says whether it has sent
// anything (a new deployment, a new funding round) since the last check.
type PolygonWallet struct {
	Address    string `yaml:"address"`
	Label      string `yaml:"label"`
	KnownNonce uint64 `yaml:"known_nonce"`
}

// URLSet is one write to a resolver.
type URLSet struct {
	Time  time.Time `json:"time"`
	Block uint64    `json:"block"`
	Key   string    `json:"key"`
	URL   string    `json:"url"`
	Tx    string    `json:"tx"`
}

// KeyState is the value a key resolves to and when it was written.
type KeyState struct {
	Key     string    `json:"key"`
	URL     string    `json:"url"`
	Since   time.Time `json:"since"`
	Changes int       `json:"changes"`
	// Live is what get() returns at report time; it should equal URL.
	Live string `json:"live"`
}

// ResolverReport is one resolver contract.
type ResolverReport struct {
	Address string     `json:"address"`
	Label   string     `json:"label"`
	Owner   string     `json:"owner,omitempty"`
	Created time.Time  `json:"created,omitempty"`
	Sets    []URLSet   `json:"sets"`
	Keys    []KeyState `json:"keys"`
	// Hosts lists every host:port the contract has ever pointed to, oldest
	// first.
	Hosts      []string  `json:"hosts"`
	LastUpdate time.Time `json:"last_update,omitempty"`
	// ScannedTo is the last block whose logs are in Sets, so the next run
	// can start after it.
	ScannedTo uint64 `json:"scanned_to,omitempty"`
	Error     string `json:"error,omitempty"`
}

// PolygonWalletReport is one watched operator wallet.
type PolygonWalletReport struct {
	Address    string `json:"address"`
	Label      string `json:"label"`
	Nonce      uint64 `json:"nonce"`
	KnownNonce uint64 `json:"known_nonce"`
	New        int64  `json:"new"`
	Error      string `json:"error,omitempty"`
}

type polyLog struct {
	Address        string   `json:"address"`
	Topics         []string `json:"topics"`
	Data           string   `json:"data"`
	BlockNumber    string   `json:"blockNumber"`
	BlockTimestamp string   `json:"blockTimestamp"`
	TxHash         string   `json:"transactionHash"`
	LogIndex       string   `json:"logIndex"`
}

// polyRPC calls the Polygon node. Reads of current state (eth_call,
// nonces, the head) fall back to e.PolygonFallback when the main node
// fails or is rate-limiting; old logs only come from the main node.
func (w *Watcher) polyRPC(ctx context.Context, e Endpoints, method string, params ...any) (json.RawMessage, error) {
	res, err := w.polyRPCAt(ctx, e.PolygonRPC, method, params...)
	if err != nil && method != "eth_getLogs" && e.PolygonFallback != "" && e.PolygonFallback != e.PolygonRPC {
		if res2, err2 := w.polyRPCAt(ctx, e.PolygonFallback, method, params...); err2 == nil {
			return res2, nil
		}
	}
	return res, err
}

func (w *Watcher) polyRPCAt(ctx context.Context, endpoint, method string, params ...any) (json.RawMessage, error) {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	raw, _, err := w.C.Do(ctx, source.Request{Method: http.MethodPost, URL: endpoint, Body: body,
		Header: http.Header{"Content-Type": {"application/json"}}})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("polygon rpc: %w", err)
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("polygon rpc: %s", resp.Error.Message)
	}
	return resp.Result, nil
}

// scanLogs pulls every log the addresses emitted with one of the topics
// from block `from` to the head, one 10,000-block window at a time.
func (w *Watcher) scanLogs(ctx context.Context, e Endpoints, addrs []string, topics []string, from uint64) ([]polyLog, uint64, error) {
	return w.scanLogsTo(ctx, e, addrs, topics, from, 0)
}

// scanLogsTo is scanLogs up to block `to` (0: the head). With no addresses
// it finds every contract that emitted one of the topics.
func (w *Watcher) scanLogsTo(ctx context.Context, e Endpoints, addrs []string, topics []string, from, to uint64) ([]polyLog, uint64, error) {
	raw, err := w.polyRPC(ctx, e, "eth_blockNumber")
	if err != nil {
		return nil, 0, err
	}
	var hs string
	_ = json.Unmarshal(raw, &hs)
	head := hexUint(hs)
	if head == 0 {
		return nil, 0, fmt.Errorf("polygon rpc: bad block number %s", raw)
	}
	if to > 0 && to < head {
		head = to
	}
	type window struct{ lo, hi uint64 }
	var windows []window
	for lo := from; lo <= head; lo += logWindow {
		hi := lo + logWindow - 1
		if hi > head {
			hi = head
		}
		windows = append(windows, window{lo, hi})
	}
	var (
		mu      sync.Mutex
		logs    []polyLog
		firstEr error
		wg      sync.WaitGroup
		next    = make(chan window)
	)
	workers := w.PolygonWorkers
	if workers <= 0 {
		workers = 4
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for win := range next {
				filter := map[string]any{
					"topics":    []any{topics},
					"fromBlock": fmt.Sprintf("0x%x", win.lo),
					"toBlock":   fmt.Sprintf("0x%x", win.hi),
				}
				if len(addrs) > 0 {
					filter["address"] = addrs
				}
				raw, err := w.polyRPC(ctx, e, "eth_getLogs", filter)
				var got []polyLog
				if err == nil {
					err = json.Unmarshal(raw, &got)
				}
				mu.Lock()
				if err != nil && firstEr == nil {
					firstEr = fmt.Errorf("logs %d-%d: %w", win.lo, win.hi, err)
				}
				logs = append(logs, got...)
				mu.Unlock()
			}
		}()
	}
	for _, win := range windows {
		next <- win
	}
	close(next)
	wg.Wait()
	sort.Slice(logs, func(i, j int) bool {
		bi, bj := hexUint(logs[i].BlockNumber), hexUint(logs[j].BlockNumber)
		if bi != bj {
			return bi < bj
		}
		return hexUint(logs[i].LogIndex) < hexUint(logs[j].LogIndex)
	})
	return logs, head, firstEr
}

// DecodeABIString reads a single ABI-encoded string (offset, length, bytes),
// the shape of both the UrlSet data and a get() return value.
func DecodeABIString(h string) (string, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(h, "0x"))
	if err != nil {
		return "", err
	}
	if len(b) < 64 {
		return "", fmt.Errorf("abi string: %d bytes", len(b))
	}
	off := beUint(b[24:32])
	if off+32 > uint64(len(b)) {
		return "", fmt.Errorf("abi string: offset %d out of range", off)
	}
	n := beUint(b[off+24 : off+32])
	if off+32+n > uint64(len(b)) {
		return "", fmt.Errorf("abi string: length %d out of range", n)
	}
	return string(b[off+32 : off+32+n]), nil
}

func beUint(b []byte) uint64 {
	var n uint64
	for _, c := range b {
		n = n<<8 | uint64(c)
	}
	return n
}

// DecodeKey turns an indexed bytes32 topic back into the key. Keys are
// stored as ASCII, NUL-padded to 32 bytes, not hashed.
func DecodeKey(topic string) string {
	b, err := hex.DecodeString(strings.TrimPrefix(topic, "0x"))
	if err != nil {
		return ""
	}
	return strings.TrimRight(string(b), "\x00")
}

// EncodeKey is the inverse, as calldata for get(bytes32).
func EncodeKey(key string) string {
	b := make([]byte, 32)
	copy(b, key)
	return hex.EncodeToString(b)
}

func hostOf(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.Host == "" {
		return u
	}
	return p.Host
}

// resumeFrom is the first block a scan still has to read: one past what a
// previous report covered, or the configured start.
func resumeFrom(configured, scannedTo uint64, blocks []uint64) uint64 {
	if scannedTo > 0 {
		return scannedTo + 1
	}
	// Reports from v0.3.0 don't record how far they scanned. Their last
	// write is a safe lower bound; anything before it is already there.
	var last uint64
	for _, b := range blocks {
		if b > last {
			last = b
		}
	}
	if last > configured {
		return last
	}
	return configured
}

func (w *Watcher) resolvers(ctx context.Context, e Endpoints, rs []Resolver, prev []ResolverReport) []ResolverReport {
	reps := make([]ResolverReport, len(rs))
	idx := map[string]int{}
	old := map[string]ResolverReport{}
	for _, p := range prev {
		if p.Error == "" {
			old[strings.ToLower(p.Address)] = p
		}
	}
	addrs := make([]string, 0, len(rs))
	var from uint64
	seen := map[string]bool{}
	for i, r := range rs {
		a := strings.ToLower(r.Address)
		reps[i] = ResolverReport{Address: a, Label: r.Label, Sets: []URLSet{}, Keys: []KeyState{}, Hosts: []string{}}
		start := r.FromBlock
		if p, ok := old[a]; ok {
			reps[i].Owner, reps[i].Created = p.Owner, p.Created
			var blocks []uint64
			for _, st := range p.Sets {
				reps[i].Sets = append(reps[i].Sets, st)
				seen[a+st.Tx+st.Key] = true
				blocks = append(blocks, st.Block)
			}
			start = resumeFrom(r.FromBlock, p.ScannedTo, blocks)
		}
		if i == 0 || start < from {
			from = start
		}
		idx[a] = i
		addrs = append(addrs, a)
	}
	logs, head, err := w.scanLogs(ctx, e, addrs, []string{topicUrlSet, topicOwnerChanged}, from)
	for i := range reps {
		if err != nil {
			reps[i].Error = err.Error()
		} else {
			reps[i].ScannedTo = head
		}
	}
	for _, l := range logs {
		i, ok := idx[strings.ToLower(l.Address)]
		if !ok || len(l.Topics) == 0 {
			continue
		}
		rep := &reps[i]
		ts := time.Unix(int64(hexUint(l.BlockTimestamp)), 0).UTC()
		switch l.Topics[0] {
		case topicOwnerChanged:
			if len(l.Topics) == 3 {
				rep.Owner = "0x" + l.Topics[2][len(l.Topics[2])-40:]
				if rep.Created.IsZero() && strings.Trim(strings.TrimPrefix(l.Topics[1], "0x"), "0") == "" {
					rep.Created = ts
				}
			}
		case topicUrlSet:
			if len(l.Topics) < 2 {
				continue
			}
			u, err := DecodeABIString(l.Data)
			if err != nil {
				continue
			}
			k := DecodeKey(l.Topics[1])
			if seen[rep.Address+l.TxHash+k] {
				continue
			}
			seen[rep.Address+l.TxHash+k] = true
			rep.Sets = append(rep.Sets, URLSet{Time: ts, Block: hexUint(l.BlockNumber), Key: k, URL: u, Tx: l.TxHash})
		}
	}
	for i := range reps {
		rep := &reps[i]
		state := map[string]*KeyState{}
		var order []string
		seenHost := map[string]bool{}
		for _, s := range rep.Sets {
			k := state[s.Key]
			if k == nil {
				k = &KeyState{Key: s.Key}
				state[s.Key] = k
				order = append(order, s.Key)
			}
			if k.URL != s.URL {
				if k.URL != "" {
					k.Changes++
				}
				k.URL, k.Since = s.URL, s.Time
			}
			if h := hostOf(s.URL); !seenHost[h] {
				seenHost[h] = true
				rep.Hosts = append(rep.Hosts, h)
			}
			rep.LastUpdate = s.Time
		}
		for _, key := range order {
			k := state[key]
			if raw, err := w.polyRPC(ctx, e, "eth_call", map[string]string{"to": rep.Address, "data": selectorGet + EncodeKey(key)}, "latest"); err == nil {
				var h string
				if json.Unmarshal(raw, &h) == nil {
					k.Live, _ = DecodeABIString(h)
				}
			}
			rep.Keys = append(rep.Keys, *k)
		}
	}
	return reps
}

func (w *Watcher) polygonWallet(ctx context.Context, e Endpoints, x PolygonWallet) PolygonWalletReport {
	rep := PolygonWalletReport{Address: strings.ToLower(x.Address), Label: x.Label, KnownNonce: x.KnownNonce}
	raw, err := w.polyRPC(ctx, e, "eth_getTransactionCount", rep.Address, "latest")
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	var h string
	_ = json.Unmarshal(raw, &h)
	rep.Nonce = hexUint(h)
	rep.New = int64(rep.Nonce) - int64(x.KnownNonce)
	return rep
}

// DecodeABIStrings reads ABI-encoded data made only of strings, such as
// the (old, new) pair a feed contract emits.
func DecodeABIStrings(h string) ([]string, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(h, "0x"))
	if err != nil {
		return nil, err
	}
	if len(b) < 64 {
		return nil, fmt.Errorf("abi strings: %d bytes", len(b))
	}
	head := beUint(b[24:32])
	if head == 0 || head%32 != 0 || head > uint64(len(b)) {
		return nil, fmt.Errorf("abi strings: bad head size %d", head)
	}
	var out []string
	for i := uint64(0); i < head/32; i++ {
		off := beUint(b[i*32+24 : i*32+32])
		if off+32 > uint64(len(b)) {
			return nil, fmt.Errorf("abi strings: offset %d out of range", off)
		}
		n := beUint(b[off+24 : off+32])
		if off+32+n > uint64(len(b)) {
			return nil, fmt.Errorf("abi strings: length %d out of range", n)
		}
		out = append(out, string(b[off+32:off+32+n]))
	}
	return out, nil
}

// Feed is a contract that announces each new value in an event rather than
// storing it under a key, like the panel-domain contract of the ErrTraffic
// ClickFix kit, which emits (old, new) on every change.
type Feed struct {
	Address   string `yaml:"address"`
	Label     string `yaml:"label"`
	Topic     string `yaml:"topic"`
	Getter    string `yaml:"getter"` // 4-byte selector returning the current value, optional
	FromBlock uint64 `yaml:"from_block"`
}

// FeedValue is one change a feed announced.
type FeedValue struct {
	Time     time.Time `json:"time"`
	Block    uint64    `json:"block"`
	Value    string    `json:"value"`
	Previous string    `json:"previous,omitempty"`
	Tx       string    `json:"tx"`
}

// FeedReport is one feed contract.
type FeedReport struct {
	Address string      `json:"address"`
	Label   string      `json:"label"`
	Values  []FeedValue `json:"values"`
	Current string      `json:"current,omitempty"`
	Since   time.Time   `json:"since,omitempty"`
	// Live is what the getter returns at report time; it should equal Current.
	Live      string `json:"live,omitempty"`
	ScannedTo uint64 `json:"scanned_to,omitempty"`
	Error     string `json:"error,omitempty"`
}

func (w *Watcher) feeds(ctx context.Context, e Endpoints, fs []Feed, prev []FeedReport) []FeedReport {
	old := map[string]FeedReport{}
	for _, p := range prev {
		if p.Error == "" {
			old[strings.ToLower(p.Address)] = p
		}
	}
	out := make([]FeedReport, 0, len(fs))
	for _, f := range fs {
		a := strings.ToLower(f.Address)
		rep := FeedReport{Address: a, Label: f.Label, Values: []FeedValue{}}
		seen := map[string]bool{}
		from := f.FromBlock
		if p, ok := old[a]; ok {
			var blocks []uint64
			for _, v := range p.Values {
				rep.Values = append(rep.Values, v)
				seen[v.Tx+v.Value] = true
				blocks = append(blocks, v.Block)
			}
			from = resumeFrom(f.FromBlock, p.ScannedTo, blocks)
		}
		logs, head, err := w.scanLogs(ctx, e, []string{a}, []string{strings.ToLower(f.Topic)}, from)
		if err != nil {
			rep.Error = err.Error()
		} else {
			rep.ScannedTo = head
		}
		for _, l := range logs {
			vals, err := DecodeABIStrings(l.Data)
			if err != nil || len(vals) == 0 {
				continue
			}
			v := FeedValue{Time: time.Unix(int64(hexUint(l.BlockTimestamp)), 0).UTC(), Block: hexUint(l.BlockNumber), Value: vals[len(vals)-1], Tx: l.TxHash}
			if len(vals) > 1 {
				v.Previous = vals[0]
			}
			if seen[v.Tx+v.Value] {
				continue
			}
			seen[v.Tx+v.Value] = true
			rep.Values = append(rep.Values, v)
		}
		sort.SliceStable(rep.Values, func(i, j int) bool { return rep.Values[i].Block < rep.Values[j].Block })
		if n := len(rep.Values); n > 0 {
			rep.Current, rep.Since = rep.Values[n-1].Value, rep.Values[n-1].Time
		}
		if f.Getter != "" {
			call := map[string]string{"to": a, "data": "0x" + strings.TrimPrefix(f.Getter, "0x")}
			if raw, err := w.polyRPC(ctx, e, "eth_call", call, "latest"); err == nil {
				var h string
				if json.Unmarshal(raw, &h) == nil {
					rep.Live, _ = DecodeABIString(h)
				}
			}
		}
		out = append(out, rep)
	}
	return out
}

// Emitter is one contract found by a topic scan.
type Emitter struct {
	Address    string    `json:"address"`
	Topic      string    `json:"topic"`
	Events     int       `json:"events"`
	First      time.Time `json:"first"`
	FirstBlock uint64    `json:"first_block"`
	FirstTx    string    `json:"first_tx"`
	Last       time.Time `json:"last"`
	LastBlock  uint64    `json:"last_block"`
	// FirstValues and LastValues are the strings in the first and last
	// event's data, when it holds only strings.
	FirstValues []string `json:"first_values,omitempty"`
	LastValues  []string `json:"last_values,omitempty"`
}

// TopicScan finds every Polygon contract that emitted one of the topics
// between two blocks (to 0: the head), with when it started and stopped and
// what its first and last events said.
func (w *Watcher) TopicScan(ctx context.Context, topics []string, from, to uint64) ([]Emitter, uint64, error) {
	e := w.E.withDefaults()
	for i := range topics {
		topics[i] = strings.ToLower(topics[i])
	}
	logs, end, err := w.scanLogsTo(ctx, e, nil, topics, from, to)
	by := map[string]*Emitter{}
	var order []string
	for _, l := range logs {
		if len(l.Topics) == 0 {
			continue
		}
		k := strings.ToLower(l.Address) + l.Topics[0]
		ts := time.Unix(int64(hexUint(l.BlockTimestamp)), 0).UTC()
		vals, _ := DecodeABIStrings(l.Data)
		x := by[k]
		if x == nil {
			x = &Emitter{Address: strings.ToLower(l.Address), Topic: l.Topics[0], First: ts, FirstBlock: hexUint(l.BlockNumber), FirstTx: l.TxHash, FirstValues: vals}
			by[k] = x
			order = append(order, k)
		}
		x.Events++
		x.Last, x.LastBlock, x.LastValues = ts, hexUint(l.BlockNumber), vals
	}
	out := make([]Emitter, 0, len(order))
	for _, k := range order {
		out = append(out, *by[k])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].FirstBlock < out[j].FirstBlock })
	return out, end, err
}
