# Maintaining the catalog

## Versioning

Bump `CatalogVersion` to the merge month whenever a catalog outcome, anchor, note, or source changes. Add a `Catalog` heading to `CHANGELOG.md` for the release.

## Sources

Each source has a typed `SourceID` in `catalog/sources.go`. Keep this table aligned with `catalog.Sources` and cite each source from an anchor or a check guide's References section.

| Source ID | Title | Publisher | Document ID | Date | URL |
|---|---|---|---|---|---|
| `nsa-pp-26-4956` | Immediate Actions to Push Toward Post-Quantum | National Security Agency | PP-26-4956 | 2026-12 | https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF |
| `cnsa-2.0` | CNSA Suite 2.0 Algorithms | National Security Agency | CNSA 2.0 | 2025-05 | https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF |
| `cnsa-1.0` | Use of Public Standards for Secure Information Sharing | Committee on National Security Systems | CNSSP 15 Annex B | 2016-01 | https://www.cnss.gov/CNSS/issuances/Policies.cfm |
| `valsorda-2026-12-02` | What to Make of the NSA Advisory | Filippo Valsorda | What to Make of the NSA Advisory | 2026-12-02 | https://words.filippo.io/nsa-advisory/ |
| `catalog-policy` | Catalog maintenance policy | Repository maintainers | docs/maintaining-the-catalog.md | 2026-12-07 |  |

## Change checklist

- Name the source clause in the commit body when a source or grading attribution changes.
- Run `go test ./cli -update` and review the `catalog.json` diff.
- Follow the [tool contribution checklist](adding-a-tool.md) for check changes.
