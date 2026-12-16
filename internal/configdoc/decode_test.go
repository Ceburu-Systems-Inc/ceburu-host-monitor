package configdoc

import (
	"strings"
	"testing"
)

func TestDecodeUsesJSONNamesAndPreservesDefaults(t *testing.T) {
	destination := struct {
		DisplayName string `json:"display_name"`
		Count       int    `json:"count"`
	}{Count: 7}
	if err := Decode(strings.NewReader("display_name: sample\n"), 1024, &destination); err != nil {
		t.Fatal(err)
	}
	if destination.DisplayName != "sample" || destination.Count != 7 {
		t.Fatalf("got %+v", destination)
	}
}

func TestDecodeRejectsAmbiguousAndUnsafeDocuments(t *testing.T) {
	for name, source := range map[string]string{
		"duplicate":          "name: one\nname: two\n",
		"numeric key":        "1: value\n",
		"alias":              "name: &value one\nother: *value\n",
		"merge":              "base: &base {name: one}\nvalue: {<<: *base}\n",
		"multiple documents": "name: one\n---\nname: two\n",
		"trailing JSON":      "{} {}",
		"tag":                "name: !unexpected value\n",
		"infinity":           "name: .inf\n",
		"empty":              " ",
		"scalar":             "value",
		"depth":              strings.Repeat("[", 66) + "0" + strings.Repeat("]", 66),
	} {
		t.Run(name, func(t *testing.T) {
			var destination any
			if err := Decode(strings.NewReader(source), 4096, &destination); err == nil {
				t.Fatal("accepted unsafe document")
			}
		})
	}
}

func TestDecodeIsStrictAndBounded(t *testing.T) {
	var destination struct {
		Name string `json:"name"`
	}
	for _, source := range []string{"unknown: value\n", "name: 123\n", "name: [value]\n", strings.Repeat(" ", 1025), "{}" + strings.Repeat(" ", 1024) + "other: hidden"} {
		if err := Decode(strings.NewReader(source), 1024, &destination); err == nil {
			t.Fatalf("accepted invalid configuration of length %d", len(source))
		}
	}
	if err := Decode(strings.NewReader(`{"name":"compatible JSON"}`), 1024, &destination); err != nil || destination.Name != "compatible JSON" {
		t.Fatalf("got %+v %v", destination, err)
	}
}
