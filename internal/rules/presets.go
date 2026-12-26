package rules

import "slices"

type Preset struct {
	Name   string
	Domain []string
	IP     []string
}

var presets = []Preset{
	{Name: "ai", Domain: []string{"geosite:openai", "geosite:anthropic", "geosite:google-gemini"}},
	{Name: "netflix", Domain: []string{"geosite:netflix"}, IP: []string{"geoip:netflix"}},
	{Name: "disney", Domain: []string{"geosite:disney"}},
	{Name: "youtube", Domain: []string{"geosite:youtube"}},
	{Name: "tiktok", Domain: []string{"geosite:tiktok"}},
	{Name: "spotify", Domain: []string{"geosite:spotify"}},
	{Name: "telegram", Domain: []string{"geosite:telegram"}, IP: []string{"geoip:telegram"}},
	{Name: "twitter", Domain: []string{"geosite:twitter"}, IP: []string{"geoip:twitter"}},
	{Name: "google", Domain: []string{"geosite:google"}, IP: []string{"geoip:google"}},
	{Name: "apple", Domain: []string{"geosite:apple"}},
	{Name: "microsoft", Domain: []string{"geosite:microsoft"}},
	{Name: "github", Domain: []string{"geosite:github"}},
	{Name: "ads", Domain: []string{"geosite:category-ads-all"}},
}

func (p Preset) clone() Preset {
	p.Domain, p.IP = slices.Clone(p.Domain), slices.Clone(p.IP)
	return p
}

func Presets() []Preset {
	result := make([]Preset, 0, len(presets))
	for _, p := range presets {
		result = append(result, p.clone())
	}
	return result
}

func LookupPreset(name string) (Preset, bool) {
	for _, p := range presets {
		if p.Name == name {
			return p.clone(), true
		}
	}
	return Preset{}, false
}
