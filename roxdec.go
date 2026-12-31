// roxdec: automatic Weaxor (.rox) finder + decrypter.
//
// Commands:
//   roxdec scan [roots...] [-h headersDir]
//   roxdec auto <key> [roots...] [-o outDir] [-h headersDir]
//   roxdec try <candidates.txt> <file.rox> [-h headersDir]
//   roxdec info <file.rox> [-h headersDir]
//   roxdec k1 <privkey> <peerpubhex>
//   roxdec selftest
//
// <key> can be: a 64-hex literal (32 bytes), a 32-byte raw file, a 64-hex text file,
// or a text/log file with 64-hex tokens (candidate list). Each value is tried both as
// K1 directly and as an X25519 private key (K1 = SHA256(X25519(value, victimPub))).
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf16"
)

const attackerPubHex = "624079679e9bdf3d74dd088ccad06bc3784b6483d7ba8ab5035a65841ac123e0"
const footerLen = 172

var attackerPub []byte

func init() { attackerPub, _ = hex.DecodeString(attackerPubHex) }

type Footer struct {
	Magic      uint32
	Version    uint32
	Field08    uint32
	HeaderLen  uint32
	Step       uint32
	ChunkSize  uint32
	Flag18     uint32
	CountField uint32
	OrigSize   uint64
	Wrapped    []byte
	WrapIV     []byte
	VictimPub  []byte
	VerifyTag  []byte
	EndMarker  uint32
}

func parseFooter(b []byte) (*Footer, error) {
	if len(b) != footerLen {
		return nil, fmt.Errorf("footer must be 172 bytes")
	}
	f := &Footer{
		Magic:      binary.LittleEndian.Uint32(b[0:4]),
		Version:    binary.LittleEndian.Uint32(b[4:8]),
		Field08:    binary.LittleEndian.Uint32(b[8:12]),
		HeaderLen:  binary.LittleEndian.Uint32(b[12:16]),
		Step:       binary.LittleEndian.Uint32(b[16:20]),
		ChunkSize:  binary.LittleEndian.Uint32(b[20:24]),
		Flag18:     binary.LittleEndian.Uint32(b[24:28]),
		CountField: binary.LittleEndian.Uint32(b[28:32]),
		OrigSize:   uint64(binary.LittleEndian.Uint32(b[0x24:0x28])) | uint64(binary.LittleEndian.Uint32(b[0x28:0x2c]))<<32,
		Wrapped:    append([]byte(nil), b[0x2c:0x58]...),
		WrapIV:     append([]byte(nil), b[0x58:0x68]...),
		VictimPub:  append([]byte(nil), b[0x68:0x88]...),
		VerifyTag:  append([]byte(nil), b[0x88:0xa8]...),
		EndMarker:  binary.LittleEndian.Uint32(b[0xa8:0xac]),
	}
	return f, nil
}

func (f *Footer) valid() error {
	if f.Magic != 0x41322112 {
		return fmt.Errorf("bad magic %08x", f.Magic)
	}
	if f.EndMarker != 0x13243344 {
		return fmt.Errorf("bad end marker %08x", f.EndMarker)
	}
	if f.Step == 0 || f.ChunkSize == 0 {
		return fmt.Errorf("bad step/chunk size")
	}
	return nil
}

func encryptedChunkCount(f *Footer) int64 {
	n := int64(f.OrigSize) / int64(f.ChunkSize)
	c := int64(0)
	for i := int64(0); i < n; i++ {
		if uint32(i)%f.Step == 0 {
			c++
		}
	}
	return c
}

// ---- ChaCha20 (RFC 8439, counter from 0, continuous stream across encrypted chunks) ----

func chachaBlock(key []byte, counter uint32, nonce []byte) [64]byte {
	var st [16]uint32
	st[0], st[1], st[2], st[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	for i := 0; i < 8; i++ {
		st[4+i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	st[12] = counter
	for i := 0; i < 3; i++ {
		st[13+i] = binary.LittleEndian.Uint32(nonce[4*i:])
	}
	x := st
	qr := func(w *[16]uint32, a, b, c, d int) {
		w[a] += w[b]
		w[d] = bits.RotateLeft32(w[d]^w[a], 16)
		w[c] += w[d]
		w[b] = bits.RotateLeft32(w[b]^w[c], 12)
		w[a] += w[b]
		w[d] = bits.RotateLeft32(w[d]^w[a], 8)
		w[c] += w[d]
		w[b] = bits.RotateLeft32(w[b]^w[c], 7)
	}
	for i := 0; i < 10; i++ {
		qr(&x, 0, 4, 8, 12)
		qr(&x, 1, 5, 9, 13)
		qr(&x, 2, 6, 10, 14)
		qr(&x, 3, 7, 11, 15)
		qr(&x, 0, 5, 10, 15)
		qr(&x, 1, 6, 11, 12)
		qr(&x, 2, 7, 8, 13)
		qr(&x, 3, 4, 9, 14)
	}
	var out [64]byte
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[4*i:], x[i]+st[i])
	}
	return out
}

type chachaState struct {
	key     []byte
	nonce   []byte
	counter uint32
	buf     [64]byte
	left    int
	off     int
}

func (s *chachaState) xor(p []byte) {
	for len(p) > 0 {
		if s.left == 0 {
			s.buf = chachaBlock(s.key, s.counter, s.nonce)
			s.counter++
			s.left = 64
			s.off = 0
		}
		n := s.left
		if n > len(p) {
			n = len(p)
		}
		for i := 0; i < n; i++ {
			p[i] ^= s.buf[s.off+i]
		}
		s.off += n
		s.left -= n
		p = p[n:]
	}
}

func aesCTR(key, iv, in []byte) []byte {
	blk, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	out := make([]byte, len(in))
	ctr := append([]byte(nil), iv...)
	var ks [16]byte
	for o := 0; o < len(in); o += 16 {
		blk.Encrypt(ks[:], ctr)
		for i := 0; i < 16 && o+i < len(in); i++ {
			out[o+i] = in[o+i] ^ ks[i]
		}
		for i := 15; i >= 0; i-- {
			ctr[i]++
			if ctr[i] != 0 {
				break
			}
		}
	}
	return out
}

func k1FromPrivPeer(priv, peer []byte) ([]byte, error) {
	curve := ecdh.X25519()
	p, err := curve.NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pub, err := curve.NewPublicKey(peer)
	if err != nil {
		return nil, err
	}
	shared, err := p.ECDH(pub)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(shared)
	return h[:], nil
}

func unwrap(f *Footer, k1 []byte) (key, nonce []byte) {
	plain := aesCTR(k1, f.WrapIV, f.Wrapped)
	if len(plain) != 44 {
		return nil, nil
	}
	return plain[:32], plain[32:44]
}

// ---- key argument handling ----

func isHex(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func hexTokens(line string) []string {
	var out []string
	i := 0
	for i < len(line) {
		if isHexChar(line[i]) {
			j := i
			for j < len(line) && isHexChar(line[j]) {
				j++
			}
			if j-i >= 64 {
				out = append(out, line[i:j])
			}
			i = j
		} else {
			i++
		}
	}
	return out
}

func isHexChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// parseKeyArg accepts: 64-hex literal; raw 32-byte file; 64-hex text file; or a text/log file containing 64-hex tokens.
func parseKeyArg(arg string) ([][]byte, error) {
	t := strings.TrimSpace(arg)
	if len(t) == 64 && isHex(t) {
		b, _ := hex.DecodeString(t)
		return [][]byte{b}, nil
	}
	data, err := os.ReadFile(arg)
	if err != nil {
		return nil, fmt.Errorf("key %q is neither 64-hex nor a readable file: %v", arg, err)
	}
	if len(data) == 32 {
		return [][]byte{append([]byte(nil), data...)}, nil
	}
	if len(data) == 64 && isHex(strings.TrimSpace(string(data))) {
		b, _ := hex.DecodeString(strings.TrimSpace(string(data)))
		return [][]byte{b}, nil
	}
	var vals [][]byte
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		for _, tok := range hexTokens(line) {
			b, e := hex.DecodeString(tok[:64])
			if e != nil {
				continue
			}
			k := string(b)
			if !seen[k] {
				seen[k] = true
				vals = append(vals, b)
			}
		}
	}
	if len(vals) == 0 {
		return nil, fmt.Errorf("no 32-byte key material found in %s", arg)
	}
	return vals, nil
}

// candidatesFor returns, for one value: X25519 with the attacker pubkey (value = victim
// ephemeral private key), X25519 with the footer victim pubkey (value = attacker private key),
// and the raw value as K1 directly.
func candidatesFor(v []byte, victimPub []byte) [][]byte {
	var out [][]byte
	if len(v) == 32 {
		if len(attackerPub) == 32 {
			if k, err := k1FromPrivPeer(v, attackerPub); err == nil {
				out = append(out, k)
			}
		}
		if len(victimPub) == 32 {
			if k, err := k1FromPrivPeer(v, victimPub); err == nil {
				out = append(out, k)
			}
		}
	}
	out = append(out, v)
	return out
}

// ---- plausibility check on decrypted sample bytes ----

func plausible(pt []byte) bool {
	if len(pt) < 16 {
		return false
	}
	// Strong signal for SQL Server data files: every 8 KB page carries its own
	// page id at +32 and page type byte 1 at +0. Chunk 0 starts at page 0.
	if len(pt) >= 8192*4 {
		pages := len(pt) / 8192
		if pages > 128 {
			pages = 128
		}
		good := 0
		for p := 0; p < pages; p++ {
			pg := pt[p*8192 : (p+1)*8192]
			if pg[0] == 1 && binary.LittleEndian.Uint32(pg[32:36]) == uint32(p) {
				good++
			}
		}
		if good*10 >= pages*7 {
			return true
		}
	}
	sigs := [][]byte{
		[]byte("TAPE"), {0x50, 0x4b, 0x03, 0x04}, []byte("Rar!"), []byte("%PDF"), []byte("SQLite format 3"),
		{0xd0, 0xcf, 0x11, 0xe0}, {0x89, 0x50, 0x4e, 0x47}, {0xff, 0xd8, 0xff}, []byte("GIF8"),
		[]byte("BZh"), {0x1f, 0x8b}, {0x37, 0x7a, 0xbc, 0xaf}, []byte("<?xml"), {0x7b, 0x5c, 0x72, 0x74, 0x66}, []byte("MZ"),
	}
	for _, s := range sigs {
		if bytes.HasPrefix(pt, s) {
			return true
		}
	}
	n := len(pt)
	if n > 4096 {
		n = 4096
	}
	zeros, printable := 0, 0
	for _, b := range pt[:n] {
		if b == 0 {
			zeros++
		}
		if (b >= 32 && b < 127) || b == 10 || b == 13 || b == 9 {
			printable++
		}
	}
	if zeros*5 >= n { // >= 20% zero bytes
		return true
	}
	if printable*10 >= 9*n { // >= 90% printable text
		return true
	}
	return false
}

// ---- scanning / discovery ----

type HeaderEntry struct {
	Path   string
	Footer *Footer
}

type FoundFile struct {
	Path       string
	Size       int64
	Footer     *Footer
	Inline     bool // footer is the last 172 bytes of the file
	HeaderPath string
	BodySize   int64
}

func decodeUTF16(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

// parseHeaderFile parses a %ProgramData%\Headers entry written by sub_14002052C:
// 32-byte prefix, path (UTF-16), second string (UTF-16), then the 172-byte footer at the end.
func parseHeaderFile(data []byte) (*HeaderEntry, error) {
	if len(data) < footerLen+32 {
		return nil, fmt.Errorf("too short")
	}
	f, err := parseFooter(data[len(data)-footerLen:])
	if err != nil || f.valid() != nil {
		return nil, fmt.Errorf("no footer at end")
	}
	var path string
	pLen := int(binary.LittleEndian.Uint16(data[22:24]))
	if pLen > 0 && pLen%2 == 0 && 32+pLen <= len(data) {
		path = decodeUTF16(data[32 : 32+pLen])
	}
	if !strings.Contains(path, "\\") && !strings.Contains(path, ":") {
		// fallback: scan UTF-16LE runs containing ".rox"
		path = scanUTF16Path(data)
	}
	return &HeaderEntry{Path: path, Footer: f}, nil
}

func scanUTF16Path(data []byte) string {
	best := ""
	for off := 0; off+2 <= len(data); off += 2 {
		var run []uint16
		for j := off; j+2 <= len(data); j += 2 {
			c := uint16(data[j]) | uint16(data[j+1])<<8
			if c == 0 {
				break
			}
			if c < 32 || c > 0x2126 {
				run = nil
				break
			}
			run = append(run, c)
		}
		if len(run) >= 6 {
			s := string(utf16.Decode(run))
			low := strings.ToLower(s)
			if strings.Contains(low, ".rox") && len(s) > len(best) {
				best = s
			}
		}
	}
	return strings.TrimRight(best, "\x00")
}

func normPath(p string) string {
	p = strings.TrimPrefix(p, `\\?\`)
	p = strings.ReplaceAll(p, "/", `\`)
	return strings.ToLower(p)
}

func loadHeaders(dir string) (map[string]*HeaderEntry, map[string]*HeaderEntry) {
	byPath := map[string]*HeaderEntry{}
	byBase := map[string]*HeaderEntry{}
	if dir == "" {
		return byPath, byBase
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return byPath, byBase
	}
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil || len(data) > 1<<20 {
			return nil
		}
		e, err := parseHeaderFile(data)
		if err != nil {
			return nil
		}
		if e.Path != "" {
			byPath[normPath(e.Path)] = e
			byBase[strings.ToLower(filepath.Base(strings.ReplaceAll(e.Path, "/", `\`)))] = e
		}
		return nil
	})
	return byPath, byBase
}

func readTail(path string, n int64) []byte {
	fh, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil || st.Size() < n {
		return nil
	}
	b := make([]byte, n)
	if _, err := fh.ReadAt(b, st.Size()-n); err != nil {
		return nil
	}
	return b
}

func scanAll(roots []string, headersDir string) []FoundFile {
	byPath, byBase := loadHeaders(headersDir)
	seen := map[string]bool{}
	var out []FoundFile
	for _, root := range roots {
		filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if seen[p] {
				return nil
			}
			seen[p] = true
			info, err := d.Info()
			if err != nil {
				return nil
			}
			low := strings.ToLower(p)
			if info.Size() >= footerLen {
				tail := readTail(p, footerLen)
				if tail != nil {
					if f, e := parseFooter(tail); e == nil && f.valid() == nil {
						out = append(out, FoundFile{Path: p, Size: info.Size(), Footer: f, Inline: true, BodySize: int64(f.OrigSize)})
						return nil
					}
				}
			}
			if strings.HasSuffix(low, ".rox") {
				np := normPath(p)
				base := strings.ToLower(filepath.Base(p))
				var he *HeaderEntry
				if e, ok := byPath[np]; ok {
					he = e
				} else if e, ok := byBase[base]; ok {
					he = e
				}
				if he != nil {
					out = append(out, FoundFile{Path: p, Size: info.Size(), Footer: he.Footer, Inline: false, HeaderPath: he.Path, BodySize: int64(he.Footer.OrigSize)})
					return nil
				}
				out = append(out, FoundFile{Path: p, Size: info.Size()})
			}
			return nil
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// ---- decryption ----

func sampleTest(path string, f *Footer, cands [][]byte) ([]byte, []byte, []byte) {
	// chunk 0 is always encrypted (0 % step == 0) when there is at least one full chunk
	cs := int64(f.ChunkSize)
	if int64(f.OrigSize) < cs {
		return nil, nil, nil
	}
	n := cs
	if n > 65536 {
		n = 65536
	}
	fh, err := os.Open(path)
	if err != nil {
		return nil, nil, nil
	}
	sample := make([]byte, n)
	_, rerr := fh.ReadAt(sample, 0)
	fh.Close()
	if rerr != nil && rerr != io.EOF {
		return nil, nil, nil
	}
	for _, k1 := range cands {
		key, nonce := unwrap(f, k1)
		if key == nil {
			continue
		}
		pt := append([]byte(nil), sample...)
		st := &chachaState{key: key, nonce: nonce}
		st.xor(pt)
		if plausible(pt) {
			return key, nonce, k1
		}
	}
	return nil, nil, nil
}

func decryptFile(in string, bodyOff int64, ff FoundFile, key, nonce []byte, outPath string) (tagOK bool, err error) {
	f := ff.Footer
	fh, err := os.Open(in)
	if err != nil {
		return false, err
	}
	defer fh.Close()
	if bodyOff != 0 {
		if _, err := fh.Seek(bodyOff, io.SeekStart); err != nil {
			return false, err
		}
	}
	out, err := os.Create(outPath)
	if err != nil {
		return false, err
	}
	defer out.Close()
	cs := int64(f.ChunkSize)
	n := ff.BodySize / cs
	h := sha256.New()
	st := &chachaState{key: key, nonce: nonce}
	buf := make([]byte, cs)
	for i := int64(0); i < n; i++ {
		if _, err := io.ReadFull(fh, buf); err != nil {
			return false, err
		}
		if uint32(i)%f.Step == 0 {
			h.Write(buf)
			st.xor(buf)
		}
		if _, err := out.Write(buf); err != nil {
			return false, err
		}
	}
	if rem := ff.BodySize % cs; rem > 0 {
		if _, err := io.CopyN(out, fh, rem); err != nil {
			return false, err
		}
	}
	tagOK = true
	if blk, e := aes.NewCipher(f.VictimPub); e == nil {
		got := make([]byte, 32)
		d := h.Sum(nil)
		blk.Encrypt(got[:16], d[:16])
		blk.Encrypt(got[16:], d[16:])
		tagOK = bytes.Equal(got, f.VerifyTag)
	} else {
		tagOK = false
	}
	return tagOK, nil
}

func defaultHeaders() string {
	if v := os.Getenv("ProgramData"); v != "" {
		p := filepath.Join(v, "Headers")
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			return p
		}
	}
	p := `C:\ProgramData\Headers`
	if st, err := os.Stat(p); err == nil && st.IsDir() {
		return p
	}
	return ""
}

// ---- argument helpers ----

type flags struct {
	out     string
	headers string
	pos     []string
}

func parseFlags(args []string) flags {
	fl := flags{out: "decrypted", headers: ""}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-o" && i+1 < len(args):
			fl.out = args[i+1]
			i++
		case a == "-h" && i+1 < len(args):
			fl.headers = args[i+1]
			i++
		case strings.HasPrefix(a, "-o="):
			fl.out = a[3:]
		case strings.HasPrefix(a, "-h="):
			fl.headers = a[3:]
		default:
			fl.pos = append(fl.pos, a)
		}
	}
	if fl.headers == "" && len(fl.pos) > 0 {
		// leave empty; caller may call defaultHeaders()
	}
	return fl
}

// ---- commands ----

func cmdScan(args []string) {
	fl := parseFlags(args)
	hd := fl.headers
	if hd == "" {
		hd = defaultHeaders()
	}
	roots := fl.pos
	if len(roots) == 0 {
		roots = []string{"."}
	}
	files := scanAll(roots, hd)
	fmt.Printf("headers dir: %s\n", hd)
	nInline, nHdr, nNone := 0, 0, 0
	for _, ff := range files {
		if ff.Footer == nil {
			nNone++
			fmt.Printf("[?   ] %s (%d bytes): no footer found\n", ff.Path, ff.Size)
			continue
		}
		f := ff.Footer
		kind := "inline"
		if !ff.Inline {
			kind = "headerdir"
			nHdr++
		} else {
			nInline++
		}
		fmt.Printf("[%-6s] %s\n         size %d orig %d step %d chunk %d encChunks %d victim %x\n", kind, ff.Path, ff.Size, f.OrigSize, f.Step, f.ChunkSize, encryptedChunkCount(f), f.VictimPub)
	}
	fmt.Printf("found %d inline, %d via headers dir, %d without footer\n", nInline, nHdr, nNone)
}

func cmdInfo(args []string) {
	fl := parseFlags(args)
	if len(fl.pos) < 1 {
		fmt.Println("usage: roxdec info <file.rox> [-h headersDir]")
		return
	}
	hd := fl.headers
	if hd == "" {
		hd = defaultHeaders()
	}
	files := scanAll([]string{fl.pos[0]}, hd)
	if len(files) == 0 {
		fmt.Println("not found")
		return
	}
	ff := files[0]
	if ff.Footer == nil {
		fmt.Println("no footer")
		return
	}
	f := ff.Footer
	fmt.Printf("file %s (%d bytes)\n", ff.Path, ff.Size)
	fmt.Printf("mode %s  body %d  orig %d\n", map[bool]string{true: "inline", false: "headers"}[ff.Inline], ff.BodySize, f.OrigSize)
	fmt.Printf("version %d step %d chunkSize %d countField %d\n", f.Version, f.Step, f.ChunkSize, f.CountField)
	fmt.Printf("wrapped %x\niv %x\nvictimPub %x\ntag %x\n", f.Wrapped, f.WrapIV, f.VictimPub, f.VerifyTag)
	fmt.Printf("full chunks %d, encrypted %d, tail %d bytes\n", f.OrigSize/uint64(f.ChunkSize), encryptedChunkCount(f), f.OrigSize%uint64(f.ChunkSize))
}

func cmdK1(args []string) {
	if len(args) < 2 {
		fmt.Println("usage: roxdec k1 <privkey(hex or file)> <pubkeyhex>")
		return
	}
	vals, err := parseKeyArg(args[0])
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	peer, err := hex.DecodeString(strings.TrimSpace(args[1]))
	if err != nil || len(peer) != 32 {
		fmt.Println("bad pubkey hex")
		os.Exit(1)
	}
	for _, v := range vals {
		k, err := k1FromPrivPeer(v, peer)
		if err != nil {
			fmt.Println(err)
			continue
		}
		fmt.Printf("%x\n", k)
	}
}

func cmdTry(args []string) {
	fl := parseFlags(args)
	if len(fl.pos) < 2 {
		fmt.Println("usage: roxdec try <candidates.txt> <file.rox> [-h headersDir]")
		return
	}
	hd := fl.headers
	if hd == "" {
		hd = defaultHeaders()
	}
	vals, err := parseKeyArg(fl.pos[0])
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	files := scanAll([]string{fl.pos[1]}, hd)
	if len(files) == 0 || files[0].Footer == nil {
		fmt.Println("file or footer not found")
		os.Exit(1)
	}
	ff := files[0]
	f := ff.Footer
	fmt.Printf("testing %d candidate(s) against %s\n", len(vals), ff.Path)
	cs := int64(f.ChunkSize)
	if int64(f.OrigSize) < cs {
		fmt.Println("file has no full chunk (nothing encrypted)")
		return
	}
	n := cs
	if n > 4096 {
		n = 4096
	}
	fh, _ := os.Open(ff.Path)
	sample := make([]byte, n)
	io.ReadFull(fh, sample)
	fh.Close()
	hits := 0
	seen := map[string]bool{}
	for _, v := range vals {
		for _, k1 := range candidatesFor(v, f.VictimPub) {
			if seen[string(k1)] {
				continue
			}
			seen[string(k1)] = true
			key, nonce := unwrap(f, k1)
			if key == nil {
				continue
			}
			pt := append([]byte(nil), sample...)
			st := &chachaState{key: key, nonce: nonce}
			st.xor(pt)
			if plausible(pt) {
				hits++
				fmt.Printf("HIT k1=%x key=%x nonce=%x head=%x\n", k1, key, nonce, pt[:16])
			}
		}
	}
	if hits == 0 {
		fmt.Println("no matching key")
	}
}

func cmdAuto(args []string) {
	fl := parseFlags(args)
	if len(fl.pos) < 1 {
		fmt.Println("usage: roxdec auto <key> [roots...] [-o outDir] [-h headersDir]")
		return
	}
	keyArg := fl.pos[0]
	roots := fl.pos[1:]
	if len(roots) == 0 {
		roots = []string{"."}
	}
	hd := fl.headers
	if hd == "" {
		hd = defaultHeaders()
	}
	vals, err := parseKeyArg(keyArg)
	if err != nil {
		fmt.Println("key:", err)
		os.Exit(1)
	}
	fmt.Printf("key values: %d, headers dir: %s\n", len(vals), hd)
	files := scanAll(roots, hd)
	if len(files) == 0 {
		fmt.Println("no .rox files found")
		return
	}
	if err := os.MkdirAll(fl.out, 0755); err != nil {
		fmt.Println("outdir:", err)
		os.Exit(1)
	}
	nOK, nFail, nSkip := 0, 0, 0
	for _, ff := range files {
		if ff.Footer == nil {
			nSkip++
			fmt.Printf("SKIP %s: no footer\n", ff.Path)
			continue
		}
		f := ff.Footer
		// determine body region in file
		bodyOff := int64(0)
		bodySize := ff.BodySize
		if ff.Inline {
			if ff.Size != int64(f.OrigSize)+footerLen {
				fmt.Printf("WARN %s: size %d != orig %d + 172\n", ff.Path, ff.Size, f.OrigSize)
			}
		} else {
			if ff.Size < int64(f.OrigSize) {
				fmt.Printf("FAIL %s: file smaller than orig size (%d < %d)\n", ff.Path, ff.Size, f.OrigSize)
				nFail++
				continue
			}
		}
		base := filepath.Base(ff.Path)
		if strings.HasSuffix(strings.ToLower(base), ".rox") {
			base = base[:len(base)-4]
		}
		outPath := filepath.Join(fl.out, base)
		if _, err := os.Stat(outPath); err == nil {
			outPath = outPath + ".dec"
		}
		if ff.Size < int64(f.ChunkSize) || bodySize < int64(f.ChunkSize) {
			// no full chunk -> nothing encrypted; just copy body
			if err := copyBody(ff.Path, bodyOff, bodySize, outPath); err != nil {
				fmt.Printf("FAIL %s: %v\n", ff.Path, err)
				nFail++
				continue
			}
			fmt.Printf("OK   %s -> %s (no full chunk, plaintext copy)\n", ff.Path, outPath)
			nOK++
			continue
		}
		cands := map[string]bool{}
		for _, v := range vals {
			for _, k1 := range candidatesFor(v, f.VictimPub) {
				cands[string(k1)] = true
			}
		}
		var list [][]byte
		for k := range cands {
			list = append(list, []byte(k))
		}
		key, nonce, k1 := sampleTest(ff.Path, f, list)
		if key == nil {
			fmt.Printf("FAIL %s: no key matched (victim %x)\n", ff.Path, f.VictimPub)
			nFail++
			continue
		}
		tagOK, err := decryptFile(ff.Path, bodyOff, ff, key, nonce, outPath)
		if err != nil {
			fmt.Printf("FAIL %s: %v\n", ff.Path, err)
			nFail++
			continue
		}
		fmt.Printf("OK   %s -> %s\n     k1=%x tag=%v\n", ff.Path, outPath, k1, tagOK)
		nOK++
	}
	fmt.Printf("done: %d ok, %d failed, %d skipped\n", nOK, nFail, nSkip)
}

func copyBody(in string, off, size int64, outPath string) error {
	fh, err := os.Open(in)
	if err != nil {
		return err
	}
	defer fh.Close()
	if off != 0 {
		if _, err := fh.Seek(off, io.SeekStart); err != nil {
			return err
		}
	}
	out, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.CopyN(out, fh, size)
	return err
}

// ---- selftest ----

func makeSynth(priv, attackerPriv []byte, origSize int64, chunk int, step uint32, headerMode bool) (fileData []byte, footer []byte, plain []byte) {
	curve := ecdh.X25519()
	// K1 = SHA256(X25519(ephemeral priv, attacker pub))
	k1, _ := k1FromPrivPeer(priv, attackerPub)
	fileKey := make([]byte, 32)
	for i := range fileKey {
		fileKey[i] = byte(i*7 + 1)
	}
	nonce := make([]byte, 12)
	for i := range nonce {
		nonce[i] = byte(i*3 + 5)
	}
	iv := make([]byte, 16)
	for i := range iv {
		iv[i] = byte(i + 0x40)
	}
	pt := make([]byte, origSize)
	pt[0], pt[1], pt[2], pt[3] = 1, 15, 0, 0
	for i := 4; i < int(origSize); i++ {
		pt[i] = byte(i%251 + 1)
	}
	// make it look MDF-ish with zeros
	for i := 64; i < 4096 && i < int(origSize); i++ {
		pt[i] = 0
	}
	ct := append([]byte(nil), pt...)
	nfull := origSize / int64(chunk)
	h := sha256.New()
	st := &chachaState{key: fileKey, nonce: nonce}
	cs := int64(chunk)
	for i := int64(0); i < nfull; i++ {
		if uint32(i)%step == 0 {
			c := ct[i*cs : (i+1)*cs]
			st.xor(c)  // encrypt first
			h.Write(c) // then hash the ciphertext
		}
	}
	wrapped := aesCTR(k1, iv, append(append([]byte(nil), fileKey...), nonce...))
	// victim pubkey: in real scheme the victim pub is the ephemeral public key (priv -> pub)
	// attacker side: X25519(attackerPriv, victimPub) == X25519(ephemeralPriv, attackerPub)
	ep, _ := curve.NewPrivateKey(priv)
	vpub := ep.PublicKey().Bytes()
	tag := make([]byte, 32)
	if blk, e := aes.NewCipher(vpub); e == nil {
		d := h.Sum(nil)
		blk.Encrypt(tag[:16], d[:16])
		blk.Encrypt(tag[16:], d[16:])
	}
	f := make([]byte, 172)
	binary.LittleEndian.PutUint32(f[0:], 0x41322112)
	binary.LittleEndian.PutUint32(f[4:], 6)
	binary.LittleEndian.PutUint32(f[8:], 1)
	binary.LittleEndian.PutUint32(f[12:], 0x28)
	binary.LittleEndian.PutUint32(f[16:], step)
	binary.LittleEndian.PutUint32(f[20:], uint32(chunk))
	binary.LittleEndian.PutUint32(f[28:], uint32(nfull))
	binary.LittleEndian.PutUint64(f[0x24:], uint64(origSize))
	copy(f[0x2c:0x58], wrapped)
	copy(f[0x58:0x68], iv)
	copy(f[0x68:0x88], vpub)
	copy(f[0x88:0xa8], tag)
	binary.LittleEndian.PutUint32(f[0xa8:], 0x13243344)
	if headerMode {
		// serialized header: 32-byte prefix + utf16 path + utf16 second + footer
		path := `C:\test\sample.rox`
		u := utf16.Encode([]rune(path))
		pb := make([]byte, 2*len(u))
		for i, c := range u {
			binary.LittleEndian.PutUint16(pb[2*i:], c)
		}
		hdr := make([]byte, 32)
		binary.LittleEndian.PutUint32(hdr[0:], 0x5CD60F62)
		binary.LittleEndian.PutUint32(hdr[4:], 0x73CE2DE8)
		hdr[11] = 83
		binary.LittleEndian.PutUint16(hdr[22:], uint16(len(pb)))
		binary.LittleEndian.PutUint16(hdr[26:], 0)
		hdr = append(hdr, pb...)
		hdr = append(hdr, f...)
		// return header blob via fileData (caller writes it as header file) and body ct as footer? simpler: return ct padded
		_ = hdr
		return ct, f, pt
	}
	return append(ct, f...), f, pt
}

func cmdSelftest() {
	curve := ecdh.X25519()
	// pick an "attacker" keypair and patch attackerPub for the test
	attPriv, _ := curve.GenerateKey(rand.Reader)
	old := attackerPub
	attackerPub = attPriv.PublicKey().Bytes()
	defer func() { attackerPub = old }()
	ephem, _ := curve.GenerateKey(rand.Reader)
	chunk, step := 0x800000, uint32(3)
	orig := int64(chunk)*3 + 12345
	fileData, _, pt := makeSynth(ephem.Bytes(), attPriv.Bytes(), orig, chunk, step, false)
	dir, _ := os.MkdirTemp("", "roxdec")
	defer os.RemoveAll(dir)
	in := filepath.Join(dir, "s.mdf.rox")
	os.WriteFile(in, fileData, 0644)
	// selftest via functions: parse footer
	f, err := parseFooter(fileData[len(fileData)-172:])
	if err != nil || f.valid() != nil {
		fmt.Println("SELFTEST FAILED:", err)
		os.Exit(1)
	}
	k1, err := k1FromPrivPeer(ephem.Bytes(), attackerPub)
	if err != nil {
		fmt.Println("SELFTEST FAILED:", err)
		os.Exit(1)
	}
	// attacker-side derivation: X25519(attPriv, victimPub) must give same K1
	victimPub := ephem.PublicKey().Bytes()
	k1b, err := k1FromPrivPeer(attPriv.Bytes(), victimPub)
	if err != nil || !bytes.Equal(k1, k1b) {
		fmt.Println("SELFTEST FAILED: attacker-side K1 differs")
		os.Exit(1)
	}
	key, nonce := unwrap(f, k1)
	if key == nil {
		fmt.Println("SELFTEST FAILED: unwrap")
		os.Exit(1)
	}
	out := filepath.Join(dir, "out.bin")
	tagOK, err := decryptFile(in, 0, FoundFile{Footer: f, Inline: true, BodySize: int64(f.OrigSize)}, key, nonce, out)
	if err != nil || !tagOK {
		fmt.Println("SELFTEST FAILED:", err, "tag", tagOK)
		os.Exit(1)
	}
	got, _ := os.ReadFile(out)
	if !bytes.Equal(got, pt) {
		fmt.Println("SELFTEST FAILED: plaintext mismatch")
		os.Exit(1)
	}
	// test plausibility gate via sampleTest
	k1c := [][]byte{k1}
	sk, sn, chosen := sampleTest(in, f, k1c)
	if sk == nil || !bytes.Equal(chosen, k1) || !bytes.Equal(sn, nonce) {
		fmt.Println("SELFTEST FAILED: sampleTest")
		os.Exit(1)
	}
	// header-mode parse test
	hp := `C:\test\sample.rox`
	u := utf16.Encode([]rune(hp))
	pb := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(pb[2*i:], c)
	}
	hdr := make([]byte, 32)
	binary.LittleEndian.PutUint32(hdr[0:], 0x5CD60F62)
	binary.LittleEndian.PutUint32(hdr[4:], 0x73CE2DE8)
	hdr[11] = 83
	binary.LittleEndian.PutUint16(hdr[22:], uint16(len(pb)))
	hdr = append(hdr, pb...)
	hdr = append(hdr, fileData[len(fileData)-172:]...)
	he, err := parseHeaderFile(hdr)
	if err != nil || he.Path != hp {
		fmt.Println("SELFTEST FAILED: header parse", err, he)
		os.Exit(1)
	}
	fmt.Println("selftest OK")
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: roxdec scan|auto|try|info|k1|selftest ...")
		return
	}
	switch os.Args[1] {
	case "scan":
		cmdScan(os.Args[2:])
	case "auto":
		cmdAuto(os.Args[2:])
	case "try":
		cmdTry(os.Args[2:])
	case "info":
		cmdInfo(os.Args[2:])
	case "k1":
		cmdK1(os.Args[2:])
	case "selftest":
		cmdSelftest()
	default:
		fmt.Println("unknown command", os.Args[1])
	}
}
