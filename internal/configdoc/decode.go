// Package configdoc decodes bounded YAML configuration using existing JSON field
// names and custom JSON unmarshaling. It does not read files or environment state.
package configdoc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

// Decode accepts one YAML mapping or sequence. JSON remains a compatible subset.
// Anchors, aliases, merge keys, duplicate/nonstring keys and custom tags are not
// supported. destination may contain defaults, which omitted fields preserve.
func Decode(reader io.Reader, maxBytes int64, destination any) error {
	if maxBytes <= 0 || maxBytes == int64(^uint64(0)>>1) {
		return errors.New("invalid configuration byte limit")
	}
	input, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return errors.New("could not read configuration")
	}
	if int64(len(input)) > maxBytes {
		return fmt.Errorf("configuration exceeds %d bytes", maxBytes)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(input))
	var document yaml.Node
	if err = decoder.Decode(&document); err != nil {
		return errors.New("configuration must contain one valid YAML document")
	}
	var extra yaml.Node
	if decoder.Decode(&extra) != io.EOF {
		return errors.New("configuration must contain exactly one YAML document")
	}
	if len(document.Content) != 1 || (document.Content[0].Kind != yaml.MappingNode && document.Content[0].Kind != yaml.SequenceNode) {
		return errors.New("configuration must be a YAML mapping or sequence")
	}
	remaining := 1_000_000
	value, err := jsonValue(&document, 0, &remaining)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return errors.New("configuration contains a value unsupported by JSON")
	}
	strict := json.NewDecoder(bytes.NewReader(encoded))
	strict.DisallowUnknownFields()
	return strict.Decode(destination)
}

func jsonValue(node *yaml.Node, depth int, remaining *int) (any, error) {
	if depth > 64 {
		return nil, errors.New("configuration nesting exceeds 64 levels")
	}
	*remaining--
	if *remaining < 0 {
		return nil, errors.New("configuration node limit exceeded")
	}
	if node.Anchor != "" || node.Kind == yaml.AliasNode {
		return nil, errors.New("YAML anchors and aliases are not supported")
	}
	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) != 1 {
			return nil, errors.New("invalid YAML document")
		}
		return jsonValue(node.Content[0], depth+1, remaining)
	case yaml.MappingNode:
		if node.Tag != "!!map" || len(node.Content)%2 != 0 {
			return nil, errors.New("invalid YAML mapping")
		}
		mapping := make(map[string]any, len(node.Content)/2)
		for index := 0; index < len(node.Content); index += 2 {
			key := node.Content[index]
			*remaining--
			if *remaining < 0 {
				return nil, errors.New("configuration node limit exceeded")
			}
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Value == "<<" || key.Anchor != "" {
				return nil, errors.New("YAML mapping keys must be strings without anchors or merge keys")
			}
			if _, exists := mapping[key.Value]; exists {
				return nil, errors.New("duplicate YAML mapping key")
			}
			value, err := jsonValue(node.Content[index+1], depth+1, remaining)
			if err != nil {
				return nil, err
			}
			mapping[key.Value] = value
		}
		return mapping, nil
	case yaml.SequenceNode:
		if node.Tag != "!!seq" {
			return nil, errors.New("unsupported YAML sequence tag")
		}
		values := make([]any, 0, len(node.Content))
		for _, child := range node.Content {
			value, err := jsonValue(child, depth+1, remaining)
			if err != nil {
				return nil, err
			}
			values = append(values, value)
		}
		return values, nil
	case yaml.ScalarNode:
		switch node.Tag {
		case "!!str", "!!bool", "!!int", "!!float", "!!null":
			var value any
			if err := node.Decode(&value); err != nil {
				return nil, errors.New("invalid YAML scalar")
			}
			return value, nil
		default:
			return nil, errors.New("unsupported YAML scalar tag; quote strings explicitly")
		}
	}
	return nil, errors.New("unsupported YAML node")
}
