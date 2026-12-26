## 0.6.0 (2026-06-26)

### Fix

- Fix optimistic key renewal returning success without calling the rotate API
- Automatic renewal: 10% attempt probability when within 28 days of `expires_at` (100% when expired); rotate HTTP timeout 5–15s (was 3s)

## 0.5.6 (2026-06-25)

## 0.5.5 (2026-06-25)

## 0.5.4 (2026-06-25)

### Fix

- repair PyPI release workflow build step

## 0.5.3 (2026-06-25)

## 0.5.2 (2026-06-25)

## 0.5.1 (2026-06-25)

### Fix

- Package renamed to `hb-client` (from `nuclei-heartbeat-client`)
- CLI command renamed to `hbclient`
- Added license classifier to pyproject.toml

## 0.5.0 (2026-05-06)

## 0.4.0 (2026-05-05)

### Fix

- packaging and CLI improvements leading up to PyPI preparation

## 0.3.4 (2026-05-04)

### Fix

- **fix-HbConfig-parameters,-could-not-set-DUPE-value-without-type-hint**: now a client can set dupe sends. warning, remember it blocks

## 0.3.3 (2026-05-03)

### Fix

- **first-commitizen-version-attempt**: using this whitespace change to test cz
