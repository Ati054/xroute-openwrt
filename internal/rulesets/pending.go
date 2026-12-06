package rulesets

import "sort"

// PendingSelected describes only downloadable components referenced by routes.
// Selected service networks share the same update cycle as domain lists.
func PendingSelected(selected []string, countries map[string]CountrySelection, snapshot Snapshot) ([]PackStatus, error) {
	known, err := index()
	if err != nil {
		return nil, err
	}
	ids, err := selectedPacks(selected, known)
	if err != nil {
		return nil, err
	}
	networks, err := snapshot.ServiceNetworks.CatalogWithSources(snapshot.ServiceNetworkSources)
	if err != nil {
		return nil, err
	}
	result := make([]PackStatus, 0, len(ids)+2*len(countries))
	add := func(id string, entries int) {
		state := "pending"
		if entries > 0 {
			state = "cached"
		}
		result = append(result, PackStatus{ID: id, State: state, Entries: entries})
	}
	for _, id := range ids {
		entries := snapshot.Packs[id].Count()
		if len(serviceNetworkFeeds[id]) != 0 {
			if snapshot.ServiceNetworks == nil && len(snapshot.ServiceNetworkSources[serviceNetworkFeeds[id][0]]) == 0 {
				add(id, 0)
				continue
			}
			entries += networks.entries(id)
			add(id, entries)
		} else if known[id].UpstreamName != "" {
			add(id, entries)
		}
	}
	for country, choice := range countries {
		if choice.Geosite {
			add("geosite:"+country, snapshot.Countries[country].Geosite.Count())
		}
		if choice.GeoIP {
			add("geoip:"+country, len(snapshot.Countries[country].GeoIP))
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}
