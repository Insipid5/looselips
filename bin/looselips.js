#!/usr/bin/env node
import { main } from '../src/cli.js';

// A closed pipe (`looselips ... | head`) is not an error: swallow stdout errors so no stack trace
// prints and, for `fix`, nothing interrupts the writes. Output is dropped; the command still finishes.
process.stdout.on('error', () => {});

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  () => {
    process.exitCode = 2;
  }
);
