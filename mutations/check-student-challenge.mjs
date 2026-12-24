/**
 * Message-recovery challenge: every mutation below breaks the CHALLENGER or the
 * CHECKER (never the display), and each must be caught by a named owning
 * assertion in an executed test. Syntax, import and unrelated runtime failures
 * do not count. Adapted from crypto-lab-nonce-collision's runner of the same name.
 *
 * Writes test-results/student-challenge-mutations.json as evidence.
 */
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'format-ward-challenge-mutations-'));
const CHALLENGE = 'src/challenge/mr-challenge.ts';
const BATCH = 'src/challenge/ff3-batch.ts';
const TESTS = ['src/challenge/mr-challenge.test.ts', 'src/challenge/mr-statistics.test.ts'];
const digest = (text) => createHash('sha256').update(text).digest('hex');
const originals = Object.fromEntries([CHALLENGE, BATCH].map((file) => [file, readFileSync(join(root, file), 'utf8')]));
const lockedRunner = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages['node_modules/crypto-lab-hidden-bit'];

const SEMANTICS = 'message-recovery game semantics > ';
const owners = {
  'checker compares the answer to the known message': SEMANTICS + 'the returns-X′ program never wins, and an answer equal to the target always does',
  'inverted scorer': SEMANTICS + 'the returns-X′ program never wins, and an answer equal to the target always does',
  'left half of the target not fresh': SEMANTICS + 'samples every (L′, L, R) with L ≠ L′ across games, sharing R',
  'right half not shared': SEMANTICS + 'samples every (L′, L, R) with L ≠ L′ across games, sharing R',
  'known and target under different tweaks': SEMANTICS + 'replays FF3-1 pairs under one shared tweak with the lab\'s WebCrypto FF3-1',
  'pair order swapped': SEMANTICS + 'replays FF3-1 pairs under one shared tweak with the lab\'s WebCrypto FF3-1',
  'null control secretly runs FF3-1': 'message-recovery success rates match the brief\'s predictions > null construction: the FF3-1 program falls to the 1/3 baseline',
  'swap-or-not with 4 rounds': SEMANTICS + 'swap-or-not matches an independent reimplementation of CL16264 Fig. 1 at 108 rounds',
  'swap-or-not decides on min instead of max': SEMANTICS + 'swap-or-not matches an independent reimplementation of CL16264 Fig. 1 at 108 rounds',
  'warm-up Feistel with 2 rounds': 'message-recovery success rates match the brief\'s predictions > warm-up, q = 128: LHR ≈ 0.746',
  'FF3-1 round index dropped': 'batched FF3-1 matches the standard and the lab\'s WebCrypto FF3-1 > reproduces every NIST ACVP FF3-1 sample vector the lab pins',
  'FF3-1 key not byte-reversed': 'batched FF3-1 matches the standard and the lab\'s WebCrypto FF3-1 > reproduces every NIST ACVP FF3-1 sample vector the lab pins',
  'examples() callable twice': SEMANTICS + 'a second examples() call aborts the game, and the failure stays fatal',
  'forgotten sticky failure': SEMANTICS + 'an oracle error stays fatal for the rest of the game',
  'scored with pending query': SEMANTICS + 'rejects a result while a query is outstanding',
  'q not honoured': SEMANTICS + 'returns exactly 2q ciphertext bytes for the q the program asked for',
  'control response becomes a plain Array': SEMANTICS + 'every construction on the 4-bit domain returns the same response representation and the same exact errors',
  'construction-dependent error message': SEMANTICS + 'every construction on the 4-bit domain returns the same response representation and the same exact errors',
  'answer length not checked': SEMANTICS + 'accepts exactly one byte inside the domain as the answer',
  'answer domain not checked': SEMANTICS + 'accepts exactly one byte inside the domain as the answer',
  'q budget off by one': SEMANTICS + 'accepts q up to each construction\'s budget and refuses everything else with one message',
  'non-integer q accepted': SEMANTICS + 'accepts q up to each construction\'s budget and refuses everything else with one message',
  'response leaks the target': SEMANTICS + 'answers examples(q) with the public fields only',
  'secrets from Math.random': SEMANTICS + 'draws every secret from crypto.getRandomValues when no test source is given',
  'fixed FF3-1 key': SEMANTICS + 'replays FF3-1 pairs under one shared tweak with the lab\'s WebCrypto FF3-1',
  'warm-up round functions shared by all tweaks': 'message-recovery success rates match the brief\'s predictions > warm-up, q = 128: LHR ≈ 0.746',
};

/** [name, [[file, before, after], ...]] — each anchor must occur exactly once. */
const mutations = [
  ['checker compares the answer to the known message', [[CHALLENGE, 'const won = guess === secrets.target;', 'const won = guess === secrets.known;']]],
  ['inverted scorer', [[CHALLENGE, 'const won = guess === secrets.target;', 'const won = guess !== secrets.target;']]],
  ['left half of the target not fresh', [[CHALLENGE, 'const offset = 1 + draw.below(half - 1);', 'const offset = 1 + 0 * draw.below(half - 1);']]],
  ['right half not shared', [[CHALLENGE, 'target: (l << spec.halfBits) | r };', 'target: (l << spec.halfBits) | (r ^ 1) };']]],
  ['known and target under different tweaks', [[CHALLENGE, 'tweakList.push(tweak, tweak);', 'tweakList.push(tweak, tweaks[(tweaks.indexOf(tweak) + 1) % tweaks.length]);']]],
  ['pair order swapped', [[CHALLENGE, 'out[k] = codeOf(cipher[k]);', 'out[k ^ 1] = codeOf(cipher[k]);']]],
  ['null control secretly runs FF3-1', [
    [CHALLENGE, 'const key = construction === "ff3-1" ? draw.bytes(32) : new Uint8Array(0);', 'const key = draw.bytes(32);'],
    [CHALLENGE, 'const ciphertexts = encryptExamples(construction, secrets, q, draw, key);', 'const ciphertexts = encryptExamples(construction === "random-perm" ? "ff3-1" : construction, secrets, q, draw, key);'],
  ]],
  ['swap-or-not with 4 rounds', [[CHALLENGE, 'export const SWAP_OR_NOT_ROUNDS = 108;', 'export const SWAP_OR_NOT_ROUNDS = 4;']]],
  ['swap-or-not decides on min instead of max', [[CHALLENGE, 'const hat = Math.max(x, partner);', 'const hat = Math.min(x, partner);']]],
  ['warm-up Feistel with 2 rounds', [[CHALLENGE, 'export const FEISTEL_IDEAL_ROUNDS = 4;', 'export const FEISTEL_IDEAL_ROUNDS = 2;']]],
  ['FF3-1 round index dropped', [[BATCH, 'p[3] = w[3] ^ i;', 'p[3] = w[3];']]],
  ['FF3-1 key not byte-reversed', [[BATCH, 'const reversedKey = rawKey.slice().reverse();', 'const reversedKey = rawKey.slice();']]],
  ['examples() callable twice', [[CHALLENGE, 'if (calls >= 1)', 'if (calls >= 2)']]],
  ['forgotten sticky failure', [
    [CHALLENGE, 'failure ??= cause instanceof Error', 'failure = cause instanceof Error'],
    [CHALLENGE, 'if (failure) throw failure;', 'if (false) throw failure;'],
  ]],
  ['scored with pending query', [[CHALLENGE, 'if (pending !== 0) return fail(', 'if (false) return fail(']]],
  ['q not honoured', [[CHALLENGE, 'const ciphertexts = encryptExamples(construction, secrets, q, draw, key);', 'const ciphertexts = encryptExamples(construction, secrets, spec.maxTweaks, draw, key);']]],
  ['control response becomes a plain Array', [[CHALLENGE, '            ciphertexts,\n          };', '            ciphertexts: construction === "random-perm" ? (Array.from(ciphertexts) as unknown as Uint8Array) : ciphertexts,\n          };']]],
  ['answer length not checked', [[CHALLENGE, 'raw.length !== 1 || raw[0]', 'raw[0]']]],
  ['answer domain not checked', [[CHALLENGE, 'raw[0] >= 1 << spec.domainBits', 'raw[0] >= 256']]],
  ['q budget off by one', [[CHALLENGE, 'raw > spec.maxTweaks)', 'raw > spec.maxTweaks + 1)']]],
  ['non-integer q accepted', [[CHALLENGE, '!Number.isInteger(raw) || raw < 1', 'raw < 1']]],
  ['response leaks the target', [[CHALLENGE, '            tweaks: q,\n', '            tweaks: q,\n            target: secrets.target,\n']]],
  ['secrets from Math.random', [[CHALLENGE, 'crypto.getRandomValues(out.subarray(offset, Math.min(length, offset + 65536)));', 'out.subarray(offset, Math.min(length, offset + 65536)).forEach((_, i, view) => { view[i] = Math.floor(Math.random() * 256); });']]],
  ['fixed FF3-1 key', [[CHALLENGE, 'construction === "ff3-1" ? draw.bytes(32) :', 'construction === "ff3-1" ? new Uint8Array(32).fill(7) :']]],
  ['warm-up round functions shared by all tweaks', [[CHALLENGE, '    for (let t = 0; t < q; t += 1) {\n      const tables = Array.from({ length: FEISTEL_IDEAL_ROUNDS }, () => new Map<number, number>());', '    const tables = Array.from({ length: FEISTEL_IDEAL_ROUNDS }, () => new Map<number, number>());\n    for (let t = 0; t < q; t += 1) {']]],
  ['construction-dependent error message', [[CHALLENGE, '        } catch (error) {\n          return fail(error);\n        }\n        pending += 1;', '        } catch (error) {\n          return fail(construction === "swap-or-not" ? new RangeError(`${(error as Error).message} `) : error);\n        }\n        pending += 1;']]],
];

const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: 0,
  baselineBuildPassed: false,
  baselineBundle: null,
  validationCommand: 'npm run build (tsc --noEmit && vite build)',
  sources: Object.fromEntries(Object.entries(originals).map(([file, text]) => [file, digest(text)])),
  testsSha256: Object.fromEntries(TESTS.map((file) => [file, digest(readFileSync(join(root, file), 'utf8'))])),
  runnerSha256: digest(readFileSync(fileURLToPath(import.meta.url), 'utf8')),
  sharedRunner: { resolved: lockedRunner.resolved, integrity: lockedRunner.integrity },
  mutations: [],
  restoredPassed: 0,
  restoredBundle: null,
  restored: false,
  allKilled: false,
};

function requireBuild(label) {
  const result = spawnSync('npm', ['run', 'build'], { cwd: temporary, encoding: 'utf8', timeout: 120_000, maxBuffer: 8 * 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error(`${label} did not typecheck and build: ${result.error ?? result.stdout + result.stderr}`);
  const entries = readdirSync(join(temporary, 'dist/assets')).filter((name) => /^index-.*\.js$/.test(name));
  if (entries.length !== 1) throw new Error(`${label} produced ${entries.length} index entry chunks.`);
  const file = `dist/assets/${entries[0]}`;
  return { file, sha256: digest(readFileSync(join(temporary, file))) };
}

function runTests() {
  const reportPath = join(temporary, 'mutation-test-report.json');
  rmSync(reportPath, { force: true });
  const result = spawnSync(process.execPath, [join(root, 'node_modules/vitest/vitest.mjs'), 'run', ...TESTS, '--reporter=json', `--outputFile=${reportPath}`, '--maxWorkers=2'], {
    cwd: temporary, encoding: 'utf8', timeout: 300_000, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  let report;
  try { report = JSON.parse(readFileSync(reportPath, 'utf8')); }
  catch { throw new Error(`Vitest did not return a test report: ${result.stderr}\n${result.stdout.slice(-1500)}`); }
  const failedAssertions = report.testResults.flatMap((file) => file.assertionResults
    .filter((test) => test.status === 'failed')
    .map((test) => ({ name: test.fullName, messages: test.failureMessages })));
  return { code: result.status, report, failedAssertions };
}

const restoreAll = () => { for (const [file, text] of Object.entries(originals)) writeFileSync(join(temporary, file), text); };

try {
  for (const dir of ['src', 'e2e', 'styles', 'public', 'python', 'scripts']) if (existsSync(join(root, dir))) cpSync(join(root, dir), join(temporary, dir), { recursive: true });
  for (const file of ['package.json', 'tsconfig.json', 'vite.config.ts', 'index.html', 'README.md']) cpSync(join(root, file), join(temporary, file));
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  evidence.baselineBundle = requireBuild('Baseline');
  evidence.baselineBuildPassed = true;
  const baseline = runTests();
  if (baseline.code !== 0 || baseline.report.numPassedTests < 1) throw new Error('Baseline tests must pass before checking mutations.');
  evidence.baselinePassed = baseline.report.numPassedTests;
  console.log(`Baseline: ${baseline.report.numPassedTests} tests passed.`);
  for (const [name, edits] of mutations) {
    restoreAll();
    for (const [file, before, after] of edits) {
      const current = readFileSync(join(temporary, file), 'utf8');
      if (current.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`);
      writeFileSync(join(temporary, file), current.replace(before, after));
    }
    const mutatedBundle = requireBuild(`Mutation ${name}`);
    if (mutatedBundle.sha256 === evidence.baselineBundle.sha256) throw new Error(`Mutation ${name} did not change the production entry bundle.`);
    const result = runTests();
    if (result.code === 0) throw new Error(`SURVIVED: ${name}`);
    const owner = result.failedAssertions.find((test) => test.name.endsWith(owners[name].split(' > ').pop()));
    if (!owner || !owner.messages.some((message) => /AssertionError|promise resolved .*instead of rejecting|expected .* to (throw|be|equal)/s.test(message))) {
      throw new Error(`Mutation ${name} did not fail its named owning assertion (${owners[name]}); failures were: ${result.failedAssertions.map((t) => t.name).join(' | ')}`);
    }
    evidence.mutations.push({
      name,
      owner: owner.name,
      failureMessages: owner.messages.map((m) => m.slice(0, 600)),
      otherFailures: result.failedAssertions.filter((t) => t !== owner).map((t) => t.name),
      typecheckPassed: true,
      buildPassed: true,
      baselineBundle: evidence.baselineBundle,
      mutatedBundle,
      mutatedSha256: Object.fromEntries(edits.map(([file]) => [file, digest(readFileSync(join(temporary, file), 'utf8'))])),
      killed: true,
    });
    console.log(`KILLED: ${name} (${owner.name}).`);
  }
  restoreAll();
  evidence.restoredBundle = requireBuild('Restoration');
  const restored = runTests();
  evidence.restoredPassed = restored.report.numPassedTests;
  evidence.restored = restored.code === 0 && evidence.restoredPassed === evidence.baselinePassed
    && evidence.restoredBundle.sha256 === evidence.baselineBundle.sha256
    && Object.entries(originals).every(([file, text]) => digest(readFileSync(join(temporary, file), 'utf8')) === digest(text)
      && digest(readFileSync(join(root, file), 'utf8')) === digest(text));
  if (!evidence.restored) throw new Error('The restored tests or original source integrity check failed.');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} challenger and checker mutations were detected by executed tests; restored source passes ${evidence.restoredPassed} tests.`);
} finally {
  mkdirSync(join(root, 'test-results'), { recursive: true });
  writeFileSync(join(root, 'test-results/student-challenge-mutations.json'), JSON.stringify(evidence, null, 2) + '\n');
  rmSync(temporary, { recursive: true, force: true });
}
