package main

// Kleine, formaat-behoudende editors voor de configbestanden van de apps (ini/conf en xml).
// Alleen de genoemde sleutels worden aangepast; volgorde, commentaar en opmaak blijven staan.

import (
	"regexp"
	"strings"
)

// iniGet leest een waarde uit een ini/conf-bestand. section "" = bovenaan / zonder secties.
func iniGet(content, section, key string) (string, bool) {
	cur := ""
	for _, ln := range strings.Split(content, "\n") {
		t := strings.TrimSpace(strings.TrimSuffix(ln, "\r"))
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			cur = t[1 : len(t)-1]
			continue
		}
		if cur != section || t == "" || t[0] == '#' || t[0] == ';' {
			continue
		}
		if i := strings.IndexByte(t, '='); i > 0 && strings.TrimSpace(t[:i]) == key {
			return strings.Trim(strings.TrimSpace(t[i+1:]), `"`), true
		}
	}
	return "", false
}

// iniSet zet sleutels in een sectie (die zo nodig wordt aangemaakt). keys bepaalt de volgorde
// waarin ontbrekende sleutels worden toegevoegd. Het scheidingsteken (" = " of "=") wordt
// overgenomen van wat al in het bestand staat.
func iniSet(content, section string, keys []string, vals map[string]string) (string, bool) {
	sep := "="
	if regexp.MustCompile(`(?m)^[^#;\[\s][^=\n]*\s=\s`).MatchString(content) {
		sep = " = "
	}
	lines := strings.Split(content, "\n")
	trailingNL := strings.HasSuffix(content, "\n")
	if trailingNL {
		lines = lines[:len(lines)-1]
	}
	done := map[string]bool{}
	cur, start, end := "", -1, -1 // [start,end) = regels van de gezochte sectie
	if section == "" {
		start = 0
	}
	changed := false
	for i, ln := range lines {
		t := strings.TrimSpace(strings.TrimSuffix(ln, "\r"))
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			if cur == section && start >= 0 && end < 0 {
				end = i
			}
			cur = t[1 : len(t)-1]
			if cur == section {
				start = i + 1
			}
			continue
		}
		if cur != section || t == "" || t[0] == '#' || t[0] == ';' {
			continue
		}
		j := strings.IndexByte(t, '=')
		if j <= 0 {
			continue
		}
		k := strings.TrimSpace(t[:j])
		v, ok := vals[k]
		if !ok || done[k] {
			continue
		}
		done[k] = true
		old := strings.Trim(strings.TrimSpace(t[j+1:]), `"`)
		if old != v {
			indent := ln[:len(ln)-len(strings.TrimLeft(ln, " \t"))]
			lines[i] = indent + k + sep + v
			changed = true
		}
	}
	if start >= 0 && end < 0 {
		end = len(lines)
	}
	var add []string
	for _, k := range keys {
		if _, ok := vals[k]; ok && !done[k] {
			add = append(add, k+sep+vals[k])
		}
	}
	if len(add) > 0 {
		changed = true
		if start < 0 { // sectie bestaat niet
			if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
				lines = append(lines, "")
			}
			lines = append(lines, "["+section+"]")
			lines = append(lines, add...)
		} else {
			// na de laatste niet-lege regel van de sectie invoegen
			at := end
			for at > start && strings.TrimSpace(lines[at-1]) == "" {
				at--
			}
			rest := append([]string{}, lines[at:]...)
			lines = append(append(lines[:at], add...), rest...)
		}
	}
	out := strings.Join(lines, "\n")
	if trailingNL || content == "" {
		out += "\n"
	}
	return out, changed
}

func xmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

func xmlUnesc(s string) string {
	return strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'", "&amp;", "&").Replace(s)
}

// xmlGet leest <Tag>waarde</Tag> (eerste voorkomen).
func xmlGet(content, tag string) (string, bool) {
	m := regexp.MustCompile(`<` + regexp.QuoteMeta(tag) + `>([^<]*)</` + regexp.QuoteMeta(tag) + `>`).FindStringSubmatch(content)
	if m == nil {
		return "", false
	}
	return xmlUnesc(m[1]), true
}

// xmlSet zet eenvoudige elementen direct onder het root-element (zoals config.xml van de *arr-apps
// en network.xml van Jellyfin). Ontbrekende elementen komen vóór de sluittag van de root.
func xmlSet(content, root string, keys []string, vals map[string]string) (string, bool) {
	changed := false
	var add []string
	for _, k := range keys {
		v, ok := vals[k]
		if !ok {
			continue
		}
		q := regexp.QuoteMeta(k)
		full := regexp.MustCompile(`<` + q + `>[^<]*</` + q + `>`)
		empty := regexp.MustCompile(`<` + q + `\s*/>`)
		want := "<" + k + ">" + xmlEsc(v) + "</" + k + ">"
		switch {
		case full.MatchString(content):
			loc := full.FindStringIndex(content)
			if content[loc[0]:loc[1]] != want {
				content = content[:loc[0]] + want + content[loc[1]:]
				changed = true
			}
		case empty.MatchString(content):
			loc := empty.FindStringIndex(content)
			content = content[:loc[0]] + want + content[loc[1]:]
			changed = true
		default:
			add = append(add, want)
		}
	}
	if len(add) > 0 {
		closeTag := "</" + root + ">"
		i := strings.LastIndex(content, closeTag)
		if i < 0 {
			return content, changed // onverwacht formaat; niets toevoegen
		}
		indent := "  "
		if m := regexp.MustCompile(`\n([ \t]+)<`).FindStringSubmatch(content); m != nil {
			indent = m[1]
		}
		ls := i
		for ls > 0 && (content[ls-1] == ' ' || content[ls-1] == '\t') {
			ls--
		}
		ins := ""
		for _, a := range add {
			ins += indent + a + "\n"
		}
		content = content[:ls] + ins + content[ls:]
		changed = true
	}
	return content, changed
}
