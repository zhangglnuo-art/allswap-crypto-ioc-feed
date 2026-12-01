# AllSwap Crypto Sanctions & Address IOC MISP Feed

Continuously updated, zero-false-positive **CC BY 4.0** threat-intelligence feed of verified cryptocurrency wallet addresses extracted directly from the official U.S. Department of the Treasury OFAC Specially Designated Nationals (`sdn_advanced.xml`) dataset, formatted for native **MISP** ingestion (`manifest.json`, `hashes.csv`, and per-currency `Event` JSON files), CSV, and freetext blocklists.

- **Hosted MISP Feed Endpoint:** [AllSwap MISP Feed Directory](https://zhangglnuo-art.github.io/allswap-crypto-ioc-feed/misp/)
- **Interactive Address & Memo Validator:** [AllSwap Multi-Chain Address Validator](https://allswap.io/tools/address-validator)
- **Cross-Chain Safety Guides:** [AllSwap Learning Center](https://allswap.io/learn)

## Feed Endpoints

- **MISP (`source_format: misp`):** `https://zhangglnuo-art.github.io/allswap-crypto-ioc-feed/misp/` (`manifest.json`, `hashes.csv`, `<event-uuid>.json`)
- **CSV:** `https://zhangglnuo-art.github.io/allswap-crypto-ioc-feed/csv/ofac_digital_currency_addresses.csv`
- **Freetext:** `https://zhangglnuo-art.github.io/allswap-crypto-ioc-feed/freetext/addresses.txt`

## Local Regeneration

```bash
python scripts/build_feed.py --out docs
```

## License

Curated feed datasets and metadata are published under **CC BY 4.0**; generator scripts are provided under **MIT**.
