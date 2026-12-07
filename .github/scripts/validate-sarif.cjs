// CI helper: validate a SARIF file against the official SARIF 2.1.0 JSON schema (the no-raw-secret
// property is covered by the unit tests in test/sarif.test.js).
//   npm i --no-save ajv@8 ajv-formats@3
//   node .github/scripts/validate-sarif.cjs <schema.json> <file.sarif> [min-results]
const fs = require('node:fs');
const Ajv = require('ajv');
const addFormats = require('ajv-formats');

const [schemaFile, sarifFile, minResults = '0'] = process.argv.slice(2);
const ajv = new Ajv({ strict: false, allErrors: true });
addFormats(ajv);
const validate = ajv.compile(JSON.parse(fs.readFileSync(schemaFile, 'utf8')));
const sarif = JSON.parse(fs.readFileSync(sarifFile, 'utf8'));
if (!validate(sarif)) {
  console.error(JSON.stringify(validate.errors, null, 2));
  process.exit(1);
}
const results = sarif.runs[0].results;
if (results.length < Number(minResults)) {
  console.error(`expected at least ${minResults} results, got ${results.length}`);
  process.exit(1);
}
console.log(`valid SARIF 2.1.0: ${results.length} results`);
