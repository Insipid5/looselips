// --json: the ScanResult as stable JSON. Contains masked values and fingerprints only.

export function renderJson(result) {
  return JSON.stringify(result, null, 2) + '\n';
}
