# SUBC catalog state samples

These four `catalog.list` response bodies are copied byte for byte from
`vectors/catalog-state-v1/` in subconscious (`cbb95ed5`), release
`catalog-state-v1`. They cover a running module, the accepting and warming
parts of a restart drain, and the running replacement. The producer's module
ID and declarations are invented. The tests add Callosum-specific declarations
in memory without changing the recorded lifecycle or omissions.
