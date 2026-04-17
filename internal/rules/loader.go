// internal/rules/loader.go
//
// configs/rules.yaml dosyasını okuyup Config struct'ına çevirir.
package rules

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Load, verilen yoldaki YAML kural dosyasını okur ve ayrıştırır.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("kural dosyası okunamadı (%s): %w", path, err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("kural dosyası ayrıştırılamadı (%s): %w", path, err)
	}
	return &cfg, nil
}
