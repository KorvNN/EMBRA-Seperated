package detect

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Logsource, Sigma kuralının hedef olay kaynağı. Category, Engine'in kuralı
// yalnız uyan event tiplerinde çalıştırması için kullanılır (bkz. Category).
type Logsource struct {
	Category string `yaml:"category"`
	Product  string `yaml:"product"`
	Service  string `yaml:"service"`
}

// Rule, tek bir Sigma kuralı. Detection ham YAML olarak alınır, compile()
// ile değerlendirilebilir selection'lara + condition ağacına derlenir.
type Rule struct {
	Title     string         `yaml:"title"`
	ID        string         `yaml:"id"`
	Level     string         `yaml:"level"` // informational|low|medium|high|critical
	Tags      []string       `yaml:"tags"`  // Sigma etiketleri; attack.tXXXX'ten ATT&CK tekniği türetilir
	Logsource Logsource      `yaml:"logsource"`
	Detection map[string]any `yaml:"detection"`

	selections map[string]*selection
	cond       expr
}

// LoadDir, bir dizindeki (alt dizinler dahil) tüm *.yml/*.yaml Sigma
// kurallarını yükler ve derler. Tek dosya birden çok YAML dokümanı (--- ile
// ayrık) içerebilir. Derlenemeyen dosyalar TÜM yüklemeyi düşürmez: atlanır
// ve birleşik hata olarak raporlanır — kalan kurallar çalışmaya devam eder.
func LoadDir(dir string) ([]*Rule, error) {
	var rules []*Rule
	var bad []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yml" && ext != ".yaml" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rs, err := ParseRules(data)
		if err != nil {
			bad = append(bad, fmt.Sprintf("%s: %v", filepath.Base(path), err))
			return nil // dosyayı atla, yüklemeye devam
		}
		rules = append(rules, rs...)
		return nil
	})
	if err == nil && len(bad) > 0 {
		err = fmt.Errorf("%d dosya atlandı: %s", len(bad), strings.Join(bad, " · "))
	}
	return rules, err
}

// ParseRules, bir YAML gövdesindeki (çok-dokümanlı olabilir) kuralları
// ayrıştırıp derler.
func ParseRules(data []byte) ([]*Rule, error) {
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	var out []*Rule
	for {
		var r Rule
		err := dec.Decode(&r)
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			return nil, err
		}
		if r.Title == "" && r.Detection == nil {
			continue // boş doküman
		}
		if err := r.compile(); err != nil {
			return nil, fmt.Errorf("%q: %w", r.Title, err)
		}
		out = append(out, &r)
	}
	return out, nil
}

// compile, ham Detection'ı selection'lara ve condition ifadesine derler.
func (r *Rule) compile() error {
	if r.Detection == nil {
		return fmt.Errorf("detection yok")
	}
	condRaw, ok := r.Detection["condition"]
	if !ok {
		return fmt.Errorf("condition yok")
	}
	condStr, ok := condRaw.(string)
	if !ok {
		return fmt.Errorf("condition string olmalı (liste/aggregation henüz desteklenmiyor)")
	}
	r.selections = make(map[string]*selection)
	for name, v := range r.Detection {
		if name == "condition" {
			continue
		}
		sel, err := buildSelection(v)
		if err != nil {
			return fmt.Errorf("selection %q: %w", name, err)
		}
		r.selections[name] = sel
	}
	names := make([]string, 0, len(r.selections))
	for n := range r.selections {
		names = append(names, n)
	}
	cond, err := compileCondition(condStr, names)
	if err != nil {
		return fmt.Errorf("condition %q: %w", condStr, err)
	}
	r.cond = cond
	return nil
}

// matches, derlenmiş kuralı bir alan haritasına uygular.
func (r *Rule) matches(f map[string]string) bool {
	matched := make(map[string]bool, len(r.selections))
	for name, sel := range r.selections {
		matched[name] = sel.match(f)
	}
	return r.cond(matched)
}

// ---- selection derleme ------------------------------------------------------

func buildSelection(v any) (*selection, error) {
	switch t := v.(type) {
	case map[string]any:
		g, err := buildGroup(t)
		if err != nil {
			return nil, err
		}
		return &selection{groups: []andGroup{g}}, nil
	case []any:
		sel := &selection{}
		for _, item := range t {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("selection listesi map öğeleri bekler, %T geldi", item)
			}
			g, err := buildGroup(m)
			if err != nil {
				return nil, err
			}
			sel.groups = append(sel.groups, g)
		}
		return sel, nil
	default:
		return nil, fmt.Errorf("desteklenmeyen selection tipi %T", v)
	}
}

func buildGroup(m map[string]any) (andGroup, error) {
	g := make(andGroup, 0, len(m))
	for key, val := range m {
		mt, err := buildMatcher(key, val)
		if err != nil {
			return nil, err
		}
		g = append(g, mt)
	}
	return g, nil
}

func buildMatcher(key string, val any) (matcher, error) {
	parts := strings.Split(key, "|")
	m := matcher{field: parts[0], mods: parts[1:]}
	// Bilinmeyen modifier = bilinmeyen semantik: kuralı sessizce yanlış
	// değerlendirmek yerine yüklemeyi reddederiz (base64offset, cidr, lt…).
	for _, mod := range m.mods {
		switch mod {
		case "contains", "startswith", "endswith", "re", "all":
		default:
			return m, fmt.Errorf("desteklenmeyen modifier %q (alan %s)", mod, m.field)
		}
	}
	m.values = toStrings(val)
	m.null = hasNull(val)
	m.all = m.has("all")
	if m.has("re") {
		for _, v := range m.values {
			re, err := regexp.Compile(v)
			if err != nil {
				return m, fmt.Errorf("regexp %q: %w", v, err)
			}
			m.re = append(m.re, re)
		}
		return m, nil
	}
	// Joker (*/?) içeren değerler mod'a uygun anchoring'le derlenir.
	mode := "plain"
	switch {
	case m.has("contains"):
		mode = "contains"
	case m.has("startswith"):
		mode = "startswith"
	case m.has("endswith"):
		mode = "endswith"
	}
	for i, v := range m.values {
		re, wild, err := sigmaGlob(v, mode)
		if err != nil {
			return m, fmt.Errorf("joker deseni %q: %w", v, err)
		}
		if wild {
			if m.glob == nil {
				m.glob = make([]*regexp.Regexp, len(m.values))
			}
			m.glob[i] = re
		}
	}
	return m, nil
}

// hasNull, ham YAML değerinde null (alan-yok beklentisi) olup olmadığını söyler.
func hasNull(val any) bool {
	switch t := val.(type) {
	case nil:
		return true
	case []any:
		for _, x := range t {
			if x == nil {
				return true
			}
		}
	}
	return false
}

func (m matcher) has(mod string) bool {
	for _, x := range m.mods {
		if x == mod {
			return true
		}
	}
	return false
}

func toStrings(val any) []string {
	switch t := val.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			out = append(out, scalar(x))
		}
		return out
	default:
		return []string{scalar(val)}
	}
}

func scalar(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case nil:
		return ""
	default:
		return fmt.Sprintf("%v", t)
	}
}
