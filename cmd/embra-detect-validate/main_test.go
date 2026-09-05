package main

import (
	"path/filepath"
	"testing"

	"embra/internal/detect"
)

func TestShippedDetectorMatrix(t *testing.T) {
	rules, filters, err := detect.LoadDir(filepath.Join("..", "..", "configs", "sigma"))
	if err != nil {
		t.Fatal(err)
	}
	results := runMatrix(detect.NewEngine(rules, filters), detectorMatrix())
	if len(results) < 20 {
		t.Fatalf("matris beklenenden küçük: %d", len(results))
	}
	for _, result := range results {
		if !result.Passed {
			t.Errorf("%s/%s başarısız: %s", result.Layer, result.Name, result.Reason)
		}
	}
}

func TestExpectationEvaluation(t *testing.T) {
	if !contains([]string{"a", "b"}, "b") || contains([]string{"a"}, "b") {
		t.Fatal("contains yanlış sonuç verdi")
	}
}
