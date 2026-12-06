package policy

import (
	"bytes"
	"fmt"
	"io"
	"os"

	"gopkg.in/yaml.v3"
)

// LoadFile strictly decodes and validates one policy YAML file.
func LoadFile(path string) (Document, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return Document{}, fmt.Errorf("read policy %q: %w", path, err)
	}
	return Parse(contents)
}

// Parse strictly decodes and validates one policy YAML document.
func Parse(contents []byte) (Document, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(contents))
	decoder.KnownFields(true)
	var document Document
	if err := decoder.Decode(&document); err != nil {
		return Document{}, fmt.Errorf("decode policy: %w", err)
	}
	var additional any
	if err := decoder.Decode(&additional); err != io.EOF {
		if err == nil {
			return Document{}, fmt.Errorf("policy must contain exactly one YAML document")
		}
		return Document{}, fmt.Errorf("decode additional policy document: %w", err)
	}
	if err := document.Validate(); err != nil {
		return Document{}, err
	}
	return document, nil
}
