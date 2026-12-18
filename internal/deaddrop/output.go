package deaddrop

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// defang turns 95.135.181.84 into 95.135.181[.]84 for anything a human
// might paste into a browser.
func defang(ip string) string {
	i := strings.LastIndexByte(ip, '.')
	if i < 0 {
		return ip
	}
	return ip[:i] + "[.]" + ip[i+1:]
}

// WriteText prints a summary for a terminal.
func WriteText(out io.Writer, r *Report) {
	fmt.Fprintf(out, "%s dead drops, %s\n", r.Name, r.Generated.Format(time.RFC3339))
	for _, w := range r.Wallets {
		fmt.Fprintf(out, "\nNullReceiver %s  (%s)\n", w.Address, w.Label)
		if w.Error != "" {
			fmt.Fprintf(out, "  error: %s\n", w.Error)
			continue
		}
		fmt.Fprintf(out, "  %d pointer transactions, %d on the 1000-block schedule, padding %q\n", w.Pointers, w.OnSchedule, w.Marker)
		for _, p := range w.Periods {
			cur := ""
			if w.Current != nil && p.FirstBlock == w.Current.FirstBlock {
				cur = "  <- current"
				if !w.Active {
					cur = "  <- last (wallet quiet since " + p.Last.Format("2006-01-02") + ")"
				}
			}
			fmt.Fprintf(out, "  %s .. %s  %4d txs  %s%s\n", p.First.Format("2006-01-02 15:04"), p.Last.Format("2006-01-02 15:04"), p.Txs, defangC2(p), cur)
		}
		for _, t := range w.Transfers {
			fmt.Fprintf(out, "  %s  %-3s %s ETH  %s\n", t.Time.Format("2006-01-02 15:04"), t.Direction, t.ValueETH, t.Peer)
		}
	}
	for _, x := range r.Indexes {
		fmt.Fprintf(out, "\nBSC index %s  (%s)\n", x.Address, x.Label)
		if x.Error != "" {
			fmt.Fprintf(out, "  error: %s\n", x.Error)
		}
		fmt.Fprintf(out, "  %d pointer transactions, %d on the 256-block schedule, active %v\n", x.Pointers, x.OnSchedule, x.Active)
		for _, st := range x.Stages {
			fmt.Fprintf(out, "  %s .. %s  %4d txs  BSC block %d #%d  %s  nonce %d\n", st.First.Format("2006-01-02 15:04"), st.Last.Format("2006-01-02 15:04"), st.Pointers, st.BSCBlock, st.TxIndex, st.BSCTx, st.Nonce)
		}
	}
	if len(r.Tron) > 0 {
		fmt.Fprintf(out, "\nTRON indexes\n")
	}
	for _, t := range r.Tron {
		if t.Error != "" {
			fmt.Fprintf(out, "  %s  error: %s\n", t.Address, t.Error)
			continue
		}
		last := "-"
		if !t.Last.IsZero() {
			last = t.Last.Format("2006-01-02 15:04")
		}
		fmt.Fprintf(out, "  %s  %3d pointers / %3d txs, last %s  (%s)\n", t.Address, t.Pointers, t.Outgoing, last, t.Label)
	}
	for _, b := range r.Writers {
		if b.Error != "" {
			fmt.Fprintf(out, "\nBSC writer %s  error: %s\n", b.Address, b.Error)
			continue
		}
		fmt.Fprintf(out, "\nBSC writer %s: next nonce %d, %d transactions after nonce %d that no watched index points to", b.Address, b.Nonce, b.Unaccounted, b.KnownNonce)
		if len(b.Indexed) > 0 {
			fmt.Fprintf(out, " (indexed from Ethereum: %v)", b.Indexed)
		}
		fmt.Fprintln(out)
	}
	writeResolvers(out, r)
}

func writeResolvers(out io.Writer, r *Report) {
	for _, x := range r.Resolvers {
		fmt.Fprintf(out, "\nPolygon resolver %s  (%s)\n", x.Address, x.Label)
		if x.Error != "" {
			fmt.Fprintf(out, "  error: %s\n", x.Error)
		}
		if !x.Created.IsZero() {
			fmt.Fprintf(out, "  created %s, owner %s, %d writes\n", x.Created.Format("2006-01-02 15:04"), x.Owner, len(x.Sets))
		}
		for _, k := range x.Keys {
			live := ""
			if k.Live != "" && k.Live != k.URL {
				live = "  (get() returns " + defangURL(k.Live) + ")"
			}
			fmt.Fprintf(out, "  %-32s %s since %s, %s%s\n", k.Key, defangURL(k.URL), k.Since.Format("2006-01-02 15:04"), plural(k.Changes, "change"), live)
		}
	}
	for _, f := range r.Feeds {
		fmt.Fprintf(out, "\nPolygon feed %s  (%s)\n", f.Address, f.Label)
		if f.Error != "" {
			fmt.Fprintf(out, "  error: %s\n", f.Error)
		}
		if f.Current != "" {
			live := ""
			if f.Live != "" && f.Live != f.Current {
				live = "  (getter returns " + defangURL(f.Live) + ")"
			}
			fmt.Fprintf(out, "  %s since %s, %s%s\n", defangURL(f.Current), f.Since.Format("2006-01-02 15:04"), plural(len(f.Values), "value"), live)
		}
	}
	for _, p := range r.PolyWal {
		if p.Error != "" {
			fmt.Fprintf(out, "\nPolygon wallet %s  error: %s\n", p.Address, p.Error)
			continue
		}
		fmt.Fprintf(out, "\nPolygon wallet %s: nonce %d, %d new since %d  (%s)\n", p.Address, p.Nonce, p.New, p.KnownNonce, p.Label)
	}
}

// defangURL defangs a URL for display: hxxp://80.190.73[.]17:5000.
func defangURL(u string) string {
	h := hostOf(u)
	host, port := h, ""
	if i := strings.LastIndexByte(h, ':'); i > 0 {
		host, port = h[:i], h[i:]
	}
	return strings.Replace(strings.Replace(u, "http", "hxxp", 1), h, defang(host)+port, 1)
}

func defangC2(p Period) string {
	if p.IP1 == p.IP2 {
		return defang(p.IP1)
	}
	return defang(p.IP1) + " " + defang(p.IP2)
}

// WriteCSV writes one row per C2 period, the feed a blocklist wants.
func WriteCSV(out io.Writer, r *Report) error {
	cw := csv.NewWriter(out)
	_ = cw.Write([]string{"wallet", "ip1", "ip2", "first_seen", "last_seen", "pointer_txs", "first_block", "last_block", "current"})
	for _, w := range r.Wallets {
		for _, p := range w.Periods {
			cur := w.Active && w.Current != nil && p.FirstBlock == w.Current.FirstBlock
			_ = cw.Write([]string{w.Address, p.IP1, p.IP2, p.First.Format(time.RFC3339), p.Last.Format(time.RFC3339),
				strconv.Itoa(p.Txs), strconv.FormatUint(p.FirstBlock, 10), strconv.FormatUint(p.LastBlock, 10), strconv.FormatBool(cur)})
		}
	}
	cw.Flush()
	return cw.Error()
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// WriteResolverCSV writes every write to every watched resolver, oldest
// first: the C2 history as the contracts recorded it.
func WriteResolverCSV(out io.Writer, r *Report) error {
	cw := csv.NewWriter(out)
	_ = cw.Write([]string{"contract", "label", "key", "url", "host", "time", "block", "tx", "current"})
	for _, x := range r.Resolvers {
		cur := map[string]string{}
		for _, k := range x.Keys {
			cur[k.Key] = k.URL
		}
		last := map[string]int{}
		for i, s := range x.Sets {
			last[s.Key] = i
		}
		for i, s := range x.Sets {
			now := last[s.Key] == i && cur[s.Key] == s.URL
			_ = cw.Write([]string{x.Address, x.Label, s.Key, s.URL, hostOf(s.URL), s.Time.Format(time.RFC3339),
				strconv.FormatUint(s.Block, 10), s.Tx, strconv.FormatBool(now)})
		}
	}
	cw.Flush()
	return cw.Error()
}

// WriteFeedCSV writes every value every watched feed announced, oldest first.
func WriteFeedCSV(out io.Writer, r *Report) error {
	cw := csv.NewWriter(out)
	_ = cw.Write([]string{"contract", "label", "value", "previous", "time", "block", "tx", "current"})
	for _, f := range r.Feeds {
		for i, v := range f.Values {
			_ = cw.Write([]string{f.Address, f.Label, v.Value, v.Previous, v.Time.Format(time.RFC3339),
				strconv.FormatUint(v.Block, 10), v.Tx, strconv.FormatBool(i == len(f.Values)-1)})
		}
	}
	cw.Flush()
	return cw.Error()
}
