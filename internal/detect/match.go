package detect

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Kapsanan Sigma alt kümesi:
//   - selection: alan→değer map'i; birden çok alan AND'lenir, liste-değer OR'lanır
//   - selection listesi (list-of-maps): OR
//   - modifier'lar: contains, startswith, endswith, re, all
//   - düz değerlerde joker: * (herhangi dizi) ve ? (tek karakter);
//     \* \? \\ kaçışları literal'dir (Sigma spec)
//   - null değer: alan event'te hiç yoksa eşleşir (filtrelerde yaygın)
//   - string karşılaştırması büyük/küçük harf duyarsız (Sigma varsayılanı)
//   - condition: and / or / not / parantez, "all of them", "N of them",
//     "all of <pattern*>", "N of <pattern*>"
// Kapsam dışı (tam spec gerekirse sigma-go'ya devredilir): base64/cidr/lt/gt
// modifier'ları, alan-koleksiyon (|all list dışı), aggregation. Bilinmeyen
// modifier taşıyan kurallar YÜKLENMEZ (sessiz yanlış semantik yerine ret).

// matcher, tek bir "Alan|mod: değer(ler)" eşleşmesi.
type matcher struct {
	field  string
	mods   []string
	values []string
	re     []*regexp.Regexp // 're' modifier'ında değer başına derlenmiş regexp
	glob   []*regexp.Regexp // joker içeren düz değerler için derlenmiş desen (nil = joker yok)
	null   bool             // değerlerden biri null: alan yoksa eşleşir
	all    bool             // '|all' — değerlerin hepsi eşleşmeli (OR yerine AND)
}

func (m matcher) match(f map[string]string) bool {
	v, ok := f[m.field]
	if !ok {
		// Sigma null semantiği: "Alan: null" alanın event'te olmamasını
		// bekler (özellikle "not filter" kalıbında kullanılır).
		return m.null
	}
	lv := strings.ToLower(v)
	test := func(i int, want string) bool {
		if len(m.re) > 0 {
			return m.re[i].MatchString(v)
		}
		if m.glob != nil && m.glob[i] != nil {
			return m.glob[i].MatchString(v)
		}
		lw := strings.ToLower(want)
		switch {
		case m.has("contains"):
			return strings.Contains(lv, lw)
		case m.has("startswith"):
			return strings.HasPrefix(lv, lw)
		case m.has("endswith"):
			return strings.HasSuffix(lv, lw)
		default:
			return lv == lw
		}
	}
	if m.all {
		for i, w := range m.values {
			if !test(i, w) {
				return false
			}
		}
		return true
	}
	for i, w := range m.values {
		if test(i, w) {
			return true
		}
	}
	return false
}

// sigmaGlob, joker içeren bir Sigma değerini derlenmiş regexp'e çevirir.
// mode, anchoring'i belirler: plain ^...$, startswith ^..., endswith ...$,
// contains anchorsuz. Değerde kaçışsız joker yoksa (nil, false) döner ve
// çağıran hızlı string karşılaştırmasını kullanır.
func sigmaGlob(value, mode string) (*regexp.Regexp, bool, error) {
	hasWild := false
	hadEscape := false
	var sb strings.Builder
	sb.WriteString("(?is)")
	if mode == "plain" || mode == "startswith" {
		sb.WriteString("^")
	}
	esc := false
	for _, r := range value {
		switch {
		case esc:
			// Yalnız \* \? \\ kaçıştır; diğerlerinde backslash literal'dir.
			if r != '*' && r != '?' && r != '\\' {
				sb.WriteString(regexp.QuoteMeta("\\"))
			}
			sb.WriteString(regexp.QuoteMeta(string(r)))
			esc = false
		case r == '\\':
			esc = true
			hadEscape = true
		case r == '*':
			hasWild = true
			sb.WriteString(".*")
		case r == '?':
			hasWild = true
			sb.WriteString(".")
		default:
			sb.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	if esc {
		sb.WriteString(regexp.QuoteMeta("\\"))
	}
	if mode == "plain" || mode == "endswith" {
		sb.WriteString("$")
	}
	// Kaçış varsa (\* → literal *) düz karşılaştırma ham değeri kullanamaz;
	// regex yolu her iki durumda da doğrudur.
	if !hasWild && !hadEscape {
		return nil, false, nil
	}
	re, err := regexp.Compile(sb.String())
	return re, true, err
}

// andGroup, hepsi eşleşmesi gereken matcher kümesi.
type andGroup []matcher

func (g andGroup) match(f map[string]string) bool {
	for _, m := range g {
		if !m.match(f) {
			return false
		}
	}
	return true
}

// selection, OR'lanan andGroup'lar (list-of-maps biçimi için).
type selection struct {
	groups []andGroup
}

func (s *selection) match(f map[string]string) bool {
	for _, g := range s.groups {
		if g.match(f) {
			return true
		}
	}
	return false
}

// ---- condition ayrıştırma ---------------------------------------------------

// expr, derlenmiş condition: selection eşleşme haritasını boolean'a indirger.
type expr func(matched map[string]bool) bool

func tokenizeCond(s string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch r {
		case '(', ')':
			flush()
			toks = append(toks, string(r))
		case ' ', '\t', '\n', '\r':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return toks
}

type condParser struct {
	toks  []string
	pos   int
	names []string
}

func compileCondition(cond string, names []string) (expr, error) {
	p := &condParser{toks: tokenizeCond(cond), names: names}
	e, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("beklenmeyen token: %q", p.toks[p.pos])
	}
	return e, nil
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *condParser) next() string {
	t := p.peek()
	p.pos++
	return t
}

func (p *condParser) parseOr() (expr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "or") {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(m map[string]bool) bool { return l(m) || r(m) }
	}
	return left, nil
}

func (p *condParser) parseAnd() (expr, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "and") {
		p.next()
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(m map[string]bool) bool { return l(m) && r(m) }
	}
	return left, nil
}

func (p *condParser) parseNot() (expr, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.next()
		inner, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return func(m map[string]bool) bool { return !inner(m) }, nil
	}
	return p.parsePrimary()
}

func (p *condParser) parsePrimary() (expr, error) {
	tok := p.peek()
	if tok == "" {
		return nil, fmt.Errorf("condition beklenmedik şekilde bitti")
	}
	if tok == "(" {
		p.next()
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.next() != ")" {
			return nil, fmt.Errorf("kapanış parantezi eksik")
		}
		return inner, nil
	}
	// Nicelik belirteci: "all of ..." | "N of ..."
	if strings.EqualFold(tok, "all") || isNumber(tok) {
		return p.parseQuantifier()
	}
	// Düz selection adı.
	name := p.next()
	if !p.known(name) {
		return nil, fmt.Errorf("bilinmeyen selection %q", name)
	}
	return func(m map[string]bool) bool { return m[name] }, nil
}

func (p *condParser) parseQuantifier() (expr, error) {
	quant := p.next() // "all" | sayı
	if !strings.EqualFold(p.next(), "of") {
		return nil, fmt.Errorf("nicelik belirtecinde 'of' bekleniyordu")
	}
	target := p.next()
	var targets []string
	if strings.EqualFold(target, "them") {
		targets = append(targets, p.names...)
	} else {
		for _, n := range p.names {
			if wildcardMatch(target, n) {
				targets = append(targets, n)
			}
		}
	}
	need := len(targets) // "all"
	if !strings.EqualFold(quant, "all") {
		n, _ := strconv.Atoi(quant)
		need = n
	}
	ts := targets
	return func(m map[string]bool) bool {
		if len(ts) == 0 {
			return false
		}
		c := 0
		for _, t := range ts {
			if m[t] {
				c++
			}
		}
		return c >= need
	}, nil
}

func (p *condParser) known(name string) bool {
	for _, n := range p.names {
		if n == name {
			return true
		}
	}
	return false
}

func isNumber(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
}

// wildcardMatch, Sigma condition'ındaki '*' joker'li selection desenini eşler
// (ör. "selection_*").
func wildcardMatch(pattern, name string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == name
	}
	parts := strings.Split(pattern, "*")
	rest := name
	for i, part := range parts {
		if part == "" {
			continue
		}
		idx := strings.Index(rest, part)
		if idx < 0 {
			return false
		}
		if i == 0 && idx != 0 {
			return false // ilk parça baştan eşleşmeli
		}
		rest = rest[idx+len(part):]
	}
	// Son parça boş değilse name onunla bitmeli.
	if last := parts[len(parts)-1]; last != "" {
		return strings.HasSuffix(name, last)
	}
	return true
}
