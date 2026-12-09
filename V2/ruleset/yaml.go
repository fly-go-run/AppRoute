package ruleset

import (
	"bytes"

	"go.yaml.in/yaml/v3"
)

// payloadDoc is the document of a YAML rule set: Clash writes the entries under `payload:`, some files under `rules:`.
type payloadDoc struct {
	Payload []string `yaml:"payload"`
	Rules   []string `yaml:"rules"`
}

func (d *payloadDoc) entries() []string {
	if len(d.Payload) > 0 {
		return d.Payload
	}
	return d.Rules
}

// yamlEntries hands over the entries of a YAML set. A well-formed document is read as one; a document with a broken line (a
// hand-edited file) is read the way Clash does, line by line, so the lines that are fine still count and the broken ones are
// left out.
func yamlEntries(buf []byte, feed func(string) error) error {
	var doc payloadDoc
	if err := yaml.Unmarshal(buf, &doc); err == nil {
		for _, e := range doc.entries() {
			if err := feed(e); err != nil {
				return err
			}
		}
		return nil
	}
	return yamlLineEntries(buf, feed)
}

// yamlLineEntries finds the head (a single line that, followed by a list item, reads as a payload list) and then reads every
// later line as an item of that list on its own.
func yamlLineEntries(buf []byte, feed func(string) error) error {
	const probe = "  - ''"
	var head []byte
	for len(buf) > 0 {
		line := buf
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			line, buf = buf[:i+1], buf[i+1:]
		} else {
			buf = nil
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 || trimmed[0] == '#' {
			continue
		}
		if head == nil {
			var doc payloadDoc
			candidate := append(append([]byte{}, line...), probe...)
			if !bytes.HasSuffix(line, []byte("\n")) {
				candidate = append(append(append([]byte{}, line...), '\n'), probe...)
			}
			if yaml.Unmarshal(candidate, &doc) == nil && len(doc.entries()) > 0 {
				head = append([]byte{}, line...)
				if !bytes.HasSuffix(head, []byte("\n")) {
					head = append(head, '\n')
				}
			}
			continue
		}
		var doc payloadDoc
		item := append(append([]byte{}, head...), line...)
		if yaml.Unmarshal(item, &doc) != nil {
			continue
		}
		if es := doc.entries(); len(es) > 0 {
			if err := feed(es[0]); err != nil {
				return err
			}
		}
	}
	return nil
}
