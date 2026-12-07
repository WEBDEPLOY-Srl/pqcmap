// SPDX-License-Identifier: Apache-2.0

package catalog

import "fmt"

type SourceID string

const (
	SourceNSAAdvisory   SourceID = "nsa-pp-26-4956"
	SourceCNSA20        SourceID = "cnsa-2.0"
	SourceCNSA10        SourceID = "cnsa-1.0"
	SourceValsorda2026  SourceID = "valsorda-2026-12-02"
	SourceCatalogPolicy SourceID = "catalog-policy"
)

type Source struct {
	ID         SourceID
	Title      string
	Publisher  string
	DocumentID string
	Date       string
	URL        string
}

var SourceIDs = []SourceID{SourceNSAAdvisory, SourceCNSA20, SourceCNSA10, SourceValsorda2026, SourceCatalogPolicy}

var Sources = map[SourceID]Source{
	SourceNSAAdvisory: {
		ID: SourceNSAAdvisory, Title: "Immediate Actions to Push Toward Post-Quantum",
		Publisher: "National Security Agency", DocumentID: "PP-26-4956", Date: "2026-12",
		URL: "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF",
	},
	SourceCNSA20: {
		ID: SourceCNSA20, Title: "CNSA Suite 2.0 Algorithms",
		Publisher: "National Security Agency", DocumentID: "CNSA 2.0", Date: "2025-05",
		URL: "https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF",
	},
	SourceCNSA10: {
		ID: SourceCNSA10, Title: "Use of Public Standards for Secure Information Sharing",
		Publisher: "Committee on National Security Systems", DocumentID: "CNSSP 15 Annex B", Date: "2016-01",
		URL: "https://www.cnss.gov/CNSS/issuances/Policies.cfm",
	},
	SourceValsorda2026: {
		ID: SourceValsorda2026, Title: "What to Make of the NSA Advisory",
		Publisher: "Filippo Valsorda", DocumentID: "What to Make of the NSA Advisory", Date: "2026-12-02",
		URL: "https://words.filippo.io/nsa-advisory/",
	},
	SourceCatalogPolicy: {
		ID: SourceCatalogPolicy, Title: "Catalog maintenance policy",
		Publisher: "Repository maintainers", DocumentID: "docs/maintaining-the-catalog.md", Date: "2026-12-07",
	},
}

var AnchorValues = []Anchor{
	AnchorUnset, AnchorAdvisory1, AnchorAdvisory2, AnchorAdvisory3, AnchorAdvisory4,
	AnchorAdvisory5, AnchorAdvisory6, AnchorCNSA10, AnchorCNSA20, AnchorLocalPolicy, AnchorValsorda,
}

func ParseSourceID(raw string) (SourceID, error) {
	for _, value := range SourceIDs {
		if raw == string(value) {
			return value, nil
		}
	}
	return "", fmt.Errorf("unknown catalog source %q", raw)
}

func (value *SourceID) UnmarshalText(data []byte) error {
	parsed, err := ParseSourceID(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

var anchorSources = map[Anchor][]SourceID{
	AnchorAdvisory1:   {SourceNSAAdvisory},
	AnchorAdvisory2:   {SourceNSAAdvisory},
	AnchorAdvisory3:   {SourceNSAAdvisory},
	AnchorAdvisory4:   {SourceNSAAdvisory},
	AnchorAdvisory5:   {SourceNSAAdvisory},
	AnchorAdvisory6:   {SourceNSAAdvisory},
	AnchorCNSA10:      {SourceCNSA10},
	AnchorCNSA20:      {SourceCNSA20},
	AnchorLocalPolicy: {SourceCatalogPolicy},
	AnchorValsorda:    {SourceValsorda2026},
}
