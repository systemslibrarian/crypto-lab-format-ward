import {
  FF1Round,
  MIN_DOMAIN_SIZE,
  bytesToHex,
  ff1Decrypt,
  ff1Encrypt,
  ff1EncryptTraced,
  generateRandomKeyHex,
  hexToBytes,
  importAes256KeyFromHex,
  importFf3KeyFromHex,
  stringToSymbols,
  symbolsToString
} from "./ff1";
import { ff3_1Decrypt, ff3_1Encrypt } from "./ff3";
import { DEMO_QUERY_BUDGET, runCodebookAttack, feasibility } from "./attack";
import {
  MaskedFormat,
  fromDigitSymbols,
  isCreditCardCandidate,
  stripCardSeparators,
  luhnValid,
  mergeMaskedDigits,
  parseMaskedFormat,
  toDigitSymbols,
  validateCustomAlphabet
} from "./formats";

const DEFAULT_FF1_TWEAK = "39383736353433323130";
const DEFAULT_FF3_1_TWEAK = "d8e7920afa330a";
// The decimal floor is 10^6. The FF3-1 bound of 2^96 fits at most 28 decimal digits per half.
const MIN_DECIMAL_LENGTH = 6;
const MAX_FF3_1_DECIMAL_LENGTH = 56;

function setText(id: string, text: string): void {
  const el = document.getElementById(id);
  if (el) {
    el.textContent = text;
  }
}
function getInputValue(id: string): string {
  const el = document.getElementById(id) as HTMLInputElement | null;
  if (!el) {
    throw new Error(`Missing input #${id}`);
  }
  return el.value;
}

function setInputValue(id: string, value: string): void {
  const el = document.getElementById(id) as HTMLInputElement | null;
  if (el) {
    el.value = value;
  }
}

function normalizeHex(input: string): string {
  return input.trim().toLowerCase();
}

async function parseAes256Key(id: string): Promise<CryptoKey> {
  const keyHex = normalizeHex(getInputValue(id));
  return importAes256KeyFromHex(keyHex);
}

async function parseKeyPair(id: string): Promise<{ ff1Key: CryptoKey; ff3Key: CryptoKey }> {
  const keyHex = normalizeHex(getInputValue(id));
  if (hexToBytes(keyHex).length !== 32) {
    throw new Error("AES-256 key must be exactly 64 hex chars.");
  }
  const ff1Key = await importAes256KeyFromHex(keyHex);
  // FF3-1 runs AES under the byte-reversed key (NIST SP 800-38G Rev.1).
  const ff3Key = await importFf3KeyFromHex(keyHex);
  return { ff1Key, ff3Key };
}

function disableButton(id: string): void {
  const el = document.getElementById(id) as HTMLButtonElement | null;
  if (el) el.disabled = true;
}

function enableButton(id: string): void {
  const el = document.getElementById(id) as HTMLButtonElement | null;
  if (el) el.disabled = false;
}

function parseOptionalHexTweak(hex: string): Uint8Array {
  const normalized = normalizeHex(hex);
  if (normalized.length === 0) {
    return new Uint8Array();
  }
  return hexToBytes(normalized);
}

function parseFF3_1Tweak(hex: string): Uint8Array {
  const tweak = hexToBytes(normalizeHex(hex));
  if (tweak.length !== 7) {
    throw new Error("FF3-1 tweak must be exactly 14 hex chars (56 bits).");
  }
  return tweak;
}

async function runVectorSmokeCheck(): Promise<void> {
  try {
    const ff1Key = await importAes256KeyFromHex(
      "2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f7f036d6f04fc6a94"
    );
    const ff1Pt = toDigitSymbols("0123456789");
    const ff1Ct = await ff1Encrypt(ff1Key, 10, ff1Pt, hexToBytes("39383736353433323130"));
    const ff1CtStr = fromDigitSymbols(ff1Ct);

    // ACVP FF3-1 AES-128 vector (tg1/tc1). FF3-1 runs AES under the reversed key.
    const ff3Key = await importFf3KeyFromHex("2de79d232df5585d68ce47882ae256d6");
    const ff3Pt = toDigitSymbols("3992520240");
    const ff3Ct = await ff3_1Encrypt(ff3Key, 10, ff3Pt, hexToBytes("cbd09280979564"));
    const ff3CtStr = fromDigitSymbols(ff3Ct);

    const ff1Expected = "1001623463";
    const ff3Expected = "8901801106";

    const ok = ff1CtStr === ff1Expected && ff3CtStr === ff3Expected;
    if (ok) {
      setText("vector-status", "Vector smoke check passed: FF1 (AES-256) and historical FF3-1 (AES-128) each matched one published encryption example.");
      return;
    }

    setText(
      "vector-status",
      `Vector mismatch. FF1=${ff1CtStr} (exp ${ff1Expected}), FF3-1=${ff3CtStr} (exp ${ff3Expected}).`
    );
  } catch (error) {
    setText("vector-status", `Vector check failed: ${(error as Error).message}`);
  }
}

function wireKeyGenerators(): void {
  const pairs: Array<{ buttonId: string; inputId: string }> = [
    { buttonId: "mask-key-gen", inputId: "mask-key" },
    { buttonId: "cmp-key-gen", inputId: "cmp-key" },
    { buttonId: "custom-key-gen", inputId: "custom-key" },
    { buttonId: "rounds-key-gen", inputId: "rounds-key" },
    { buttonId: "fail-key-gen", inputId: "fail-key" }
  ];

  const cardKey = document.getElementById("cc-key");
  cardKey?.addEventListener("input", () => setText("cc-key-status", ""));
  document.getElementById("cc-key-gen")?.addEventListener("click", () => {
    let key: string;
    try {
      key = generateRandomKeyHex(32);
    } catch {
      setText("cc-key-status", "Could not generate a key. The key field is unchanged.");
      return;
    }
    setInputValue("cc-key", key);
    cardKey?.dispatchEvent(new Event("input", { bubbles: true }));
  });

  for (const pair of pairs) {
    const btn = document.getElementById(pair.buttonId) as HTMLButtonElement | null;
    btn?.addEventListener("click", () => {
      setInputValue(pair.inputId, generateRandomKeyHex(32));
      document.getElementById(pair.inputId)?.dispatchEvent(new Event("input", { bubbles: true }));
    });
  }
}

// A fixed demo key + tweak for the zero-config "Start here" step. This is real
// FF1 over real AES-256 — the same primitive the panels below use — just with a
// preset key so a newcomer meets the behaviour before meeting key management.
const START_DEMO_KEY_HEX =
  "2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f7f036d6f04fc6a94";
const START_TWEAK = "39383736353433323130";

function setBadge(id: string, ok: boolean, label: string): void {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = label;
  el.classList.remove("shape-idle", "shape-ok", "shape-bad");
  el.classList.add(ok ? "shape-ok" : "shape-bad");
}

function wireStartHere(): void {
  const button = document.getElementById("start-run") as HTMLButtonElement | null;
  const input = document.getElementById("start-plain") as HTMLInputElement | null;
  if (!button || !input) return;
  const setPending = (pending: boolean): void => {
    button.setAttribute("aria-busy", String(pending));
    button.setAttribute("aria-disabled", String(pending));
  };
  let revision = 0;
  let encryptionRequested = false;
  function clearResult(): void {
    for (const id of ["start-plain-out", "start-cipher-out", "start-plain-annot", "start-cipher-annot"]) {
      setText(id, "—");
    }
    for (const [id, label] of [["start-shape-badge", "Shape not checked"], ["start-luhn-badge", "Luhn not checked"]] as const) {
      const badge = document.getElementById(id);
      if (badge) {
        badge.classList.remove("shape-ok", "shape-bad");
        badge.classList.add("shape-idle");
        badge.textContent = label;
      }
    }
  }
  const run = async (): Promise<void> => {
    const current = ++revision;
    clearResult();
    const raw = input.value.replace(/\s+/g, "");
    if (!/^\d{16}$/.test(raw)) {
      encryptionRequested = false;
      setPending(false);
      setText("start-status", "Enter exactly 16 digits (spaces are ignored).");
      input.setAttribute("aria-invalid", "true");
      input.focus();
      return;
    }
    encryptionRequested = true;
    input.removeAttribute("aria-invalid");
    setPending(true);
    setText("start-status", "Running…");
    try {
      const useTweak = (document.getElementById("start-tweak-toggle") as HTMLInputElement | null)?.checked;
      const tweak = useTweak ? hexToBytes(START_TWEAK) : new Uint8Array();

      const key = await importAes256KeyFromHex(START_DEMO_KEY_HEX);
      const cipher = fromDigitSymbols(await ff1Encrypt(key, 10, toDigitSymbols(raw), tweak));

      if (current !== revision) return;
      setText("start-plain-out", raw);
      setText("start-cipher-out", cipher);
      setText("start-plain-annot", `${raw.length} digits · radix 10`);
      setText(
        "start-cipher-annot",
        `${cipher.length} digits · radix 10${useTweak ? " · tweak on" : ""}`
      );

      const sameShape = cipher.length === raw.length && /^\d+$/.test(cipher);
      setBadge(
        "start-shape-badge",
        sameShape,
        sameShape ? `same ${cipher.length} digits, same alphabet` : "shape changed"
      );
      const luhnOk = luhnValid(cipher);
      setText(
        "start-luhn-badge",
        `Plaintext ${luhnValid(raw) ? "passes" : "fails"} Luhn; ciphertext ${luhnOk ? "passes" : "fails"} Luhn`
      );
      setText(
        "start-status",
        useTweak
          ? "Encrypted with the fixed example tweak. Toggle it off to rerun with the empty tweak."
          : "Same length, same character set — that is format preservation. Now toggle the tweak."
      );
    } catch {
      if (current !== revision) return;
      setText("start-status", "Encryption did not finish. No ciphertext was produced. Try Encrypt again.");
    } finally {
      if (current === revision) setPending(false);
    }
  };
  button.addEventListener("click", () => {
    if (button.getAttribute("aria-busy") === "true") return;
    void run();
  });
  input.addEventListener("input", () => {
    revision++;
    encryptionRequested = false;
    input.removeAttribute("aria-invalid");
    clearResult();
    setPending(false);
    setText("start-status", "Input changed. Press Encrypt to check it.");
  });
  document.getElementById("start-tweak-toggle")?.addEventListener("change", () => {
    if (encryptionRequested) void run();
  });
}

function wirePanel1(): void {
  const plaintext = document.querySelector<HTMLInputElement>("#cc-plain")!;
  const formatError = document.querySelector<HTMLElement>("#cc-plain-error")!;
  const clearFormatError = (): void => {
    formatError.hidden = true;
    plaintext.removeAttribute("aria-invalid");
    plaintext.setAttribute("aria-describedby", "cc-scope");
  };
  plaintext.addEventListener("input", () => {
    if (!formatError.hidden && isCreditCardCandidate(plaintext.value)) clearFormatError();
  });

  wireRevisionedRun({
    buttonId: "cc-run",
    statusId: "cc-status",
    outputIds: ["cc-ff1-out", "cc-ff3-out", "cc-ff1-luhn", "cc-ff3-luhn", "cc-roundtrip"],
    placeholder: "—",
    inputIds: ["cc-plain", "cc-key", "cc-ff1-tweak", "cc-ff3-tweak"],
    run: async (isCurrent) => {
      if (!isCreditCardCandidate(plaintext.value)) {
        formatError.hidden = false;
        plaintext.setAttribute("aria-invalid", "true");
        plaintext.setAttribute("aria-describedby", "cc-scope cc-plain-error");
        setText("cc-status", "Check the 16-digit classroom value before trying again.");
        plaintext.focus();
        return;
      }
      clearFormatError();
      try {
        const input = stripCardSeparators(plaintext.value);

        const { ff1Key, ff3Key } = await parseKeyPair("cc-key");
        const ff1Tweak = parseOptionalHexTweak(getInputValue("cc-ff1-tweak"));
        const ff31Tweak = parseFF3_1Tweak(getInputValue("cc-ff3-tweak"));
        const symbols = toDigitSymbols(input);

        const ff1Ct = await ff1Encrypt(ff1Key, 10, symbols, ff1Tweak);
        const ff31Ct = await ff3_1Encrypt(ff3Key, 10, symbols, ff31Tweak);

        const ff1Cipher = fromDigitSymbols(ff1Ct);
        const ff31Cipher = fromDigitSymbols(ff31Ct);

        const ff1Back = fromDigitSymbols(await ff1Decrypt(ff1Key, 10, ff1Ct, ff1Tweak));
        const ff31Back = fromDigitSymbols(await ff3_1Decrypt(ff3Key, 10, ff31Ct, ff31Tweak));

        if (!isCurrent()) return;
        setText("cc-ff1-out", ff1Cipher);
        setText("cc-ff3-out", ff31Cipher);
        setText("cc-ff1-luhn", luhnValid(ff1Cipher) ? "Luhn valid" : "Luhn invalid");
        setText("cc-ff3-luhn", luhnValid(ff31Cipher) ? "Luhn valid" : "Luhn invalid");
        setText("cc-roundtrip", `FF1\u2009\u2192\u2009${ff1Back} | FF3-1\u2009\u2192\u2009${ff31Back}`);
        setText("cc-status", ff1Back === input && ff31Back === input
          ? "Both decryptions match the input digits. Luhn checks are shown separately."
          : "At least one round trip did not match the input. Check the results.");
      } catch (error) {
        if (!isCurrent()) return;
        setText("cc-status", (error as Error).message);
      }
    }
  });
}

/**
 * Wire a panel's run button so that editing any of its inputs retires the
 * previous result instead of leaving it on screen beside the new input.
 *
 * `wireStartHere` already does this by hand with a revision counter. These
 * panels had no such guard: after a successful run, changing an input left the
 * old ciphertext, the old round-trip value, the old symbol count and "Done." in
 * place, so the page showed a result that did not belong to the input next to
 * it. The same counter also stops a slower earlier run from repainting over a
 * newer one, and clearing on entry means a failed run no longer leaves the
 * previous run's outputs standing under an error message.
 */
function wireRevisionedRun(opts: {
  buttonId: string;
  statusId: string;
  outputIds: readonly string[];
  inputIds: readonly string[];
  /**
   * The empty marker these outputs ship in the markup, so a cleared panel is
   * byte-identical to a panel nobody has run yet. Panels 2-4 use an ASCII
   * hyphen; Start Here uses an em dash.
   */
  placeholder?: string;
  clearDerived?: () => void;
  editStatus?: () => string | undefined;
  run: (isCurrent: () => boolean) => Promise<void>;
}): void {
  const { buttonId, statusId, outputIds, inputIds, placeholder = "-", clearDerived, editStatus, run } = opts;
  const button = document.querySelector<HTMLButtonElement>(`#${buttonId}`);
  if (!button) return;
  let revision = 0;
  const setPending = (pending: boolean): void => {
    button.setAttribute("aria-busy", String(pending));
    button.setAttribute("aria-disabled", String(pending));
  };
  setPending(false);
  const clearOutputs = (): void => {
    for (const id of outputIds) setText(id, placeholder);
    clearDerived?.();
  };
  button.addEventListener("click", () => {
    if (button.getAttribute("aria-busy") === "true") return;
    void (async (): Promise<void> => {
      const current = ++revision;
      clearOutputs();
      setPending(true);
      setText(statusId, "Running...");
      try {
        await run(() => current === revision);
      } finally {
        if (current === revision) setPending(false);
      }
    })();
  });
  for (const id of inputIds) {
    const field = document.getElementById(id);
    if (!field) continue;
    field.addEventListener(field.tagName === "SELECT" ? "change" : "input", () => {
      revision += 1;
      clearOutputs();
      setPending(false);
      setText(statusId, editStatus?.() ?? "Input changed. Run again to refresh these values.");
    });
  }
}

function wirePanel2(): void {
  const valueField = document.querySelector<HTMLInputElement>("#mask-plain")!;
  wireRevisionedRun({
    buttonId: "mask-run",
    statusId: "mask-status",
    outputIds: ["mask-mask", "mask-out", "mask-back"],
    inputIds: ["mask-plain", "mask-format", "mask-key", "mask-tweak"],
    clearDerived: () => {
      valueField.removeAttribute("aria-invalid");
      valueField.setAttribute("aria-describedby", "mask-plain-help");
    },
    run: async (isCurrent) => {
      const format = (document.getElementById("mask-format") as HTMLSelectElement).value as MaskedFormat;
      const raw = valueField.value;
      let parsed: ReturnType<typeof parseMaskedFormat>;
      try {
        parsed = parseMaskedFormat(raw, format);
      } catch (error) {
        setText("mask-status", (error as Error).message);
        valueField.setAttribute("aria-invalid", "true");
        valueField.setAttribute("aria-describedby", "mask-plain-help mask-status");
        valueField.focus();
        return;
      }
      try {
        const key = await parseAes256Key("mask-key");
        const tweak = parseOptionalHexTweak(getInputValue("mask-tweak"));
        const encryptedDigits = await ff1Encrypt(key, 10, toDigitSymbols(parsed.digits), tweak);
        const cipher = mergeMaskedDigits(parsed.normalized, parsed.digitIndexes, fromDigitSymbols(encryptedDigits));
        const decryptedDigits = await ff1Decrypt(key, 10, encryptedDigits, tweak);
        const restored = mergeMaskedDigits(parsed.normalized, parsed.digitIndexes, fromDigitSymbols(decryptedDigits));

        if (!isCurrent()) return;
        setText("mask-mask", parsed.mask);
        setText("mask-out", cipher);
        setText("mask-back", restored);
        setText("mask-status", restored === parsed.normalized
          ? "Decryption restored the input digits and separators." + (raw === parsed.normalized ? "" : " Outer whitespace was ignored.")
          : "Decryption did not restore the input digits and separators.");
      } catch (error) {
        if (!isCurrent()) return;
        setText("mask-status", (error as Error).message);
      }
    }
  });
}

function wirePanel3(): void {
  const plaintext = document.querySelector<HTMLInputElement>("#cmp-plain")!;
  const ff3TweakField = document.querySelector<HTMLInputElement>("#cmp-ff3-tweak")!;
  plaintext.addEventListener("input", () => plaintext.removeAttribute("aria-invalid"));
  wireRevisionedRun({
    buttonId: "cmp-run",
    statusId: "cmp-status",
    outputIds: ["cmp-ff1-out", "cmp-ff3-out", "cmp-ff1-time", "cmp-ff3-time"],
    inputIds: ["cmp-plain", "cmp-key", "cmp-ff1-tweak", "cmp-ff3-tweak"],
    clearDerived: () => {
      ff3TweakField.removeAttribute("aria-invalid");
      ff3TweakField.removeAttribute("aria-describedby");
    },
    run: async (isCurrent) => {
    try {
      const plain = plaintext.value.trim();
      if (!/^\d+$/.test(plain) || plain.length < MIN_DECIMAL_LENGTH || plain.length > MAX_FF3_1_DECIMAL_LENGTH) {
        setText("cmp-status", `Enter ${MIN_DECIMAL_LENGTH}–${MAX_FF3_1_DECIMAL_LENGTH} decimal digits for this comparison.`);
        plaintext.setAttribute("aria-invalid", "true");
        plaintext.focus();
        return;
      }

      let ff31Tweak: Uint8Array;
      try {
        ff31Tweak = parseFF3_1Tweak(ff3TweakField.value);
      } catch {
        setText("cmp-status", "FF3-1 tweak must be exactly 14 hex chars (56 bits).");
        ff3TweakField.setAttribute("aria-invalid", "true");
        ff3TweakField.setAttribute("aria-describedby", "cmp-status");
        ff3TweakField.focus();
        return;
      }

      const { ff1Key, ff3Key } = await parseKeyPair("cmp-key");
      const ff1Tweak = parseOptionalHexTweak(getInputValue("cmp-ff1-tweak"));
      const pt = toDigitSymbols(plain);

      const ff1Start = performance.now();
      const ff1Cipher = await ff1Encrypt(ff1Key, 10, pt, ff1Tweak);
      const ff1Ms = performance.now() - ff1Start;

      const ff31Start = performance.now();
      const ff31Cipher = await ff3_1Encrypt(ff3Key, 10, pt, ff31Tweak);
      const ff31Ms = performance.now() - ff31Start;

      if (!isCurrent()) return;
      const ff1Output = fromDigitSymbols(ff1Cipher);
      const ff3Output = fromDigitSymbols(ff31Cipher);
      const matchesInputFormat = [ff1Output, ff3Output].every(
        output => output.length === plain.length && /^\d+$/.test(output)
      );
      setText("cmp-ff1-out", ff1Output);
      setText("cmp-ff3-out", ff3Output);
      setText("cmp-ff1-time", `${ff1Ms.toFixed(2)} ms`);
      setText("cmp-ff3-time", `${ff31Ms.toFixed(2)} ms`);
      setText("cmp-status", matchesInputFormat
        ? `Both ciphertexts match the input format of ${plain.length} decimal digits.`
        : "At least one ciphertext differs from the input’s digit count or alphabet."
      );
    } catch (error) {
      if (!isCurrent()) return;
      setText("cmp-status", (error as Error).message);
    }
    }
  });
}

function wirePanel4(): void {
  const alphabetField = document.querySelector<HTMLInputElement>("#custom-alphabet")!;
  const clearAlphabetError = (): void => {
    alphabetField.removeAttribute("aria-invalid");
    alphabetField.removeAttribute("aria-describedby");
  };
  wireRevisionedRun({
    buttonId: "custom-run",
    statusId: "custom-status",
    outputIds: ["custom-out", "custom-back", "custom-len", "custom-cipher-len", "custom-back-len"],
    inputIds: ["custom-alphabet", "custom-plain", "custom-key", "custom-tweak"],
    editStatus: () => {
      if (alphabetField.getAttribute("aria-invalid") !== "true") return;
      try {
        validateCustomAlphabet(alphabetField.value);
        clearAlphabetError();
      } catch (error) {
        return (error as Error).message;
      }
    },
    run: async (isCurrent) => {
      const alphabet = alphabetField.value;
      let radix: number;
      try {
        radix = validateCustomAlphabet(alphabet);
        clearAlphabetError();
      } catch (error) {
        setText("custom-status", (error as Error).message);
        alphabetField.setAttribute("aria-invalid", "true");
        alphabetField.setAttribute("aria-describedby", "custom-status");
        alphabetField.focus();
        return;
      }
      try {
        const plain = getInputValue("custom-plain");
        const key = await parseAes256Key("custom-key");
        const tweak = parseOptionalHexTweak(getInputValue("custom-tweak"));

        const symbols = stringToSymbols(plain, alphabet);
        const cipher = await ff1Encrypt(key, radix, symbols, tweak);
        const back = await ff1Decrypt(key, radix, cipher, tweak);

        if (!isCurrent()) return;
        setText("custom-out", symbolsToString(cipher, alphabet));
        setText("custom-back", symbolsToString(back, alphabet));
        setText("custom-len", String(symbols.length));
        setText("custom-cipher-len", String(cipher.length));
        setText("custom-back-len", String(back.length));
        setText("custom-status", "Done.");
      } catch (error) {
        if (!isCurrent()) return;
        setText("custom-status", (error as Error).message);
      }
    }
  });
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function symbolsToDigits(symbols: number[]): string {
  return fromDigitSymbols(symbols);
}

function diffMarkup(a: string, b: string): string {
  const out: string[] = [];
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const ca = a[i] ?? "";
    const cb = b[i] ?? "";
    if (ca === cb) {
      out.push(escapeHtml(cb));
    } else {
      out.push(`<span class="diff">${escapeHtml(cb)}</span>`);
    }
  }
  return out.join("");
}

function countDiff(a: string, b: string): number {
  let diff = 0;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    if (a[i] !== b[i]) diff += 1;
  }
  return diff;
}

/** Group hex into byte pairs for readability, e.g. "3f9a" -> "3f 9a". */
function groupHexBytes(hex: string): string {
  const padded = hex.length % 2 === 1 ? "0" + hex : hex;
  return (padded.match(/../g) ?? []).join(" ");
}

/**
 * Render the modular column addition (A + Y) mod r^m as an actual right-aligned
 * column sum, highlighting the leading digits dropped by the modular wrap. All
 * values are the real traced integers — nothing here is fabricated.
 */
function renderColumnAddition(round: FF1Round, radix: number): string {
  const m = round.m;
  const aDigits = symbolsToDigits(round.aBefore);
  const yStr = round.y.toString(radix);
  const sumStr = round.sumBeforeMod.toString(radix);
  const resultStr = symbolsToDigits(round.newB);
  const width = Math.max(aDigits.length, yStr.length, sumStr.length, resultStr.length);
  const pad = (str: string): string => escapeHtml(str.padStart(width, " "));
  const label = (str: string): string => str.padStart(9, " ");

  // In the pre-mod sum, the top (sumStr.length - m) digits are dropped by the modulus.
  const dropped = Math.max(0, sumStr.length - m);
  let sumMarkup = " ".repeat(width - sumStr.length);
  for (let i = 0; i < sumStr.length; i += 1) {
    const ch = escapeHtml(sumStr[i]);
    sumMarkup += i < dropped ? `<span class="wrap-drop">${ch}</span>` : ch;
  }

  const note =
    dropped > 0
      ? `Keep the rightmost ${m} digits. The crossed-out leading digits contribute whole multiples of the modulus r<sup>m</sup> = ${radix}<sup>${m}</sup>.`
      : `The sum is less than r<sup>m</sup> = ${radix}<sup>${m}</sup>, so it equals the remainder. Use leading zeros if needed to write ${m} digits.`;

  const rule = "─".repeat(width);
  return `
    <div class="col-add" role="group" aria-label="Modular column addition A plus Y">
      <pre class="col-add-grid" tabindex="0" role="region" aria-label="Column addition of A and Y in radix ${radix}">${label("A")}  ${pad(aDigits)}
${label("+ Y")}  ${pad(yStr)}
${label("")}  ${rule}
${label("= sum")}  ${sumMarkup}
${label("mod r^m")}  ${pad(resultStr)}</pre>
      <p class="hint col-add-note">${note} <span class="hint">(shown in base ${radix}; the table lists Y in hex.)</span></p>
    </div>`;
}

/** Build the visual mini-pipeline for one round: B digits -> bytes -> AES box -> Y -> column add. */
function renderRoundZoom(round: FF1Round, radix: number): string {
  const bDigits = symbolsToDigits(round.bBefore);
  const bytesHex = groupHexBytes(bytesToHex(round.internals.rightBytes));
  const macHex = groupHexBytes(bytesToHex(round.internals.macBlock));
  const sHex = groupHexBytes(bytesToHex(round.internals.sBytes));
  const d = round.internals.sBytes.length;
  const blockLength = round.internals.macBlock.length;
  const sDescription = d < blockLength
    ? `Take the first ${d} bytes of R`
    : d === blockLength
      ? `Use all ${d} bytes of R`
      : `Append AES blocks to R, then take the first ${d} bytes`;
  const yHex = round.y.toString(16);
  return `
    <ol class="pipeline" aria-label="How Y is derived at round index ${round.index}">
      <li class="pipe-step">
        <span class="pipe-num">1</span>
        <div class="pipe-body">
          <span class="pipe-title">Take B, the right half</span>
          <code class="pipe-val">${escapeHtml(bDigits)}</code>
          <span class="hint">the ${round.bBefore.length}-symbol half fed to the round function</span>
        </div>
      </li>
      <li class="pipe-step">
        <span class="pipe-num">2</span>
        <div class="pipe-body">
          <span class="pipe-title">Pack it as a big-endian number, ${round.internals.rightBytes.length} byte(s)</span>
          <code class="pipe-val">${escapeHtml(bytesHex)}</code>
          <span class="hint">B read as an integer, then written across b bytes</span>
        </div>
      </li>
      <li class="pipe-step pipe-aes">
        <span class="pipe-num">3</span>
        <div class="pipe-body">
          <span class="pipe-title">AES round function (CBC-MAC over P‖Q)</span>
          <code class="pipe-val">R = ${escapeHtml(macHex)}</code>
          <span class="hint">real AES-256 keyed pseudorandom function — this is the cryptographic core</span>
        </div>
      </li>
      <li class="pipe-step">
        <span class="pipe-num">4</span>
        <div class="pipe-body">
          <span class="pipe-title">${sDescription} to form S, then read S as the integer Y</span>
          <code class="pipe-val">S = ${escapeHtml(sHex)}</code>
          <code class="pipe-val">Y = 0x${escapeHtml(yHex)}</code>
        </div>
      </li>
      <li class="pipe-step">
        <span class="pipe-num">5</span>
        <div class="pipe-body">
          <span class="pipe-title">Add Y to A, wrap mod r<sup>m</sup> → the new half</span>
          ${renderColumnAddition(round, radix)}
        </div>
      </li>
    </ol>`;
}

interface RoundsState {
  traced: import("./ff1").FF1TracedResult | null;
  radix: number;
  step: number; // 0 = initial split, 1..10 = after round i-1
  timer: number | null;
}

function wireRoundsPanel(): void {
  const state: RoundsState = { traced: null, radix: 10, step: 0, timer: null };

  const feistelA = document.getElementById("feistel-a-val");
  const feistelB = document.getElementById("feistel-b-val");
  const stepLabel = document.getElementById("feistel-step-label");
  const zoomSelect = document.getElementById("round-zoom-select") as HTMLSelectElement | null;
  const zoomBody = document.getElementById("round-zoom-body");
  const prevBtn = document.getElementById("feistel-prev") as HTMLButtonElement | null;
  const nextBtn = document.getElementById("feistel-next") as HTMLButtonElement | null;
  const playBtn = document.getElementById("feistel-play") as HTMLButtonElement | null;

  function halfMarkup(prev: string, cur: string): string {
    const len = Math.max(prev.length, cur.length);
    let out = "";
    for (let i = 0; i < len; i += 1) {
      const c = cur[i] ?? "";
      out += prev[i] === c ? escapeHtml(c) : `<span class="digit-pulse">${escapeHtml(c)}</span>`;
    }
    return out;
  }

  function renderStep(): void {
    if (!state.traced) return;
    const rounds = state.traced.rounds;
    let aStr: string;
    let bStr: string;
    let prevA = "";
    let prevB = "";
    if (state.step === 0) {
      aStr = symbolsToDigits(rounds[0].aBefore);
      bStr = symbolsToDigits(rounds[0].bBefore);
      if (stepLabel) stepLabel.textContent = `initial split · A | B`;
    } else {
      const r = rounds[state.step - 1];
      aStr = symbolsToDigits(r.aAfter);
      bStr = symbolsToDigits(r.bAfter);
      prevA = symbolsToDigits(r.aBefore);
      prevB = symbolsToDigits(r.bBefore);
      if (stepLabel) stepLabel.textContent = `round ${state.step} of ${rounds.length} · index i=${r.index} · after swap`;
    }
    if (feistelA) feistelA.innerHTML = halfMarkup(prevA, aStr);
    if (feistelB) feistelB.innerHTML = halfMarkup(prevB, bStr);
    const focused = document.activeElement;
    if (prevBtn) prevBtn.disabled = state.step === 0;
    if (nextBtn) nextBtn.disabled = state.step >= rounds.length;
    if (focused === prevBtn && prevBtn?.disabled) nextBtn?.focus();
    if (focused === nextBtn && nextBtn?.disabled) prevBtn?.focus();
  }

  function stopPlay(): void {
    if (state.timer !== null) {
      window.clearInterval(state.timer);
      state.timer = null;
    }
    if (playBtn) playBtn.textContent = "▶ Play";
  }

  prevBtn?.addEventListener("click", () => {
    stopPlay();
    if (state.step > 0) {
      state.step -= 1;
      renderStep();
    }
  });
  nextBtn?.addEventListener("click", () => {
    stopPlay();
    if (state.traced && state.step < state.traced.rounds.length) {
      state.step += 1;
      renderStep();
    }
  });
  playBtn?.addEventListener("click", () => {
    if (!state.traced) return;
    if (state.timer !== null) {
      stopPlay();
      return;
    }
    const totalRounds = state.traced.rounds.length;
    if (state.step >= totalRounds) {
      state.step = 0;
      renderStep();
    }
    playBtn.textContent = "⏸ Pause";
    state.timer = window.setInterval(() => {
      state.step += 1;
      renderStep();
      if (state.step === totalRounds) stopPlay();
    }, 900);
  });

  zoomSelect?.addEventListener("change", () => {
    if (!state.traced || !zoomBody) return;
    const idx = Number(zoomSelect.value);
    if (Number.isNaN(idx) || zoomSelect.value === "") {
      zoomBody.innerHTML = "";
      return;
    }
    zoomBody.innerHTML = renderRoundZoom(state.traced.rounds[idx], state.radix);
  });

  const tbody = document.getElementById("rounds-tbody");
  const details = document.getElementById("rounds-table-details");
  wireRevisionedRun({
    buttonId: "rounds-run",
    statusId: "rounds-status",
    outputIds: [],
    inputIds: ["rounds-plain", "rounds-key", "rounds-tweak"],
    clearDerived: () => {
      stopPlay();
      state.traced = null;
      state.step = 0;
      for (const button of [prevBtn, nextBtn, playBtn]) {
        if (button) button.disabled = true;
      }
      if (zoomSelect) {
        zoomSelect.disabled = true;
        zoomSelect.innerHTML = '<option value="">— trace first —</option>';
      }
      zoomBody?.replaceChildren();
      tbody?.replaceChildren();
      details?.setAttribute("hidden", "");
      if (feistelA) feistelA.textContent = "—";
      if (feistelB) feistelB.textContent = "—";
      if (stepLabel) stepLabel.textContent = "round —";
      setText("rounds-split", "Press Trace Rounds to populate the walkthrough.");
      setText("rounds-final", "Ciphertext: -");
    },
    run: async (isCurrent) => {
      try {
        const plain = getInputValue("rounds-plain").trim();
        if (!/^\d+$/.test(plain) || plain.length < MIN_DECIMAL_LENGTH) {
          throw new Error(`Round walkthrough plaintext must be at least ${MIN_DECIMAL_LENGTH} digits.`);
        }
        const key = await parseAes256Key("rounds-key");
        const tweak = parseOptionalHexTweak(getInputValue("rounds-tweak"));
        const traced = await ff1EncryptTraced(key, 10, toDigitSymbols(plain), tweak);
        if (!isCurrent()) return;
        state.traced = traced;
        state.radix = traced.params.radix;
        state.step = 0;

        const u = traced.params.u;
        const v = traced.params.v;
        setText(
          "rounds-split",
          `n=${traced.params.n}, u=${u}, v=${v}, b=${traced.params.b}B, d=${traced.params.d}B. ` +
            `Initial A=${plain.slice(0, u)} | B=${plain.slice(u)}`
        );

        if (tbody) {
          const rows = traced.rounds.map((r: FF1Round) => {
            const yHex = r.y.toString(16);
            return `
              <tr>
                <td>${r.index}</td>
                <td>${r.m}</td>
                <td><code>${escapeHtml(symbolsToDigits(r.aBefore))}</code></td>
                <td><code>${escapeHtml(symbolsToDigits(r.bBefore))}</code></td>
                <td><code title="round-function output (added mod radix^m)">0x${escapeHtml(yHex)}</code></td>
                <td><code>${escapeHtml(symbolsToDigits(r.newB))}</code></td>
                <td><code><strong>${escapeHtml(symbolsToDigits(r.aAfter))}</strong> | <strong>${escapeHtml(symbolsToDigits(r.bAfter))}</strong></code></td>
              </tr>`;
          });
          tbody.innerHTML = rows.join("");
        }

        // Populate the round-zoom picker and default to round 0.
        if (zoomSelect) {
          zoomSelect.disabled = false;
          zoomSelect.innerHTML = traced.rounds
            .map((r) => `<option value="${r.index}">Round ${r.index + 1} · i=${r.index} (m=${r.m})</option>`)
            .join("");
          zoomSelect.value = "0";
        }
        if (zoomBody) zoomBody.innerHTML = renderRoundZoom(traced.rounds[0], state.radix);

        if (prevBtn) prevBtn.disabled = true;
        if (nextBtn) nextBtn.disabled = false;
        if (playBtn) playBtn.disabled = false;
        renderStep();

        // The round table starts hidden: before a trace it would be a
        // header-only shell — a focusable scroll region with nothing in it,
        // and a table whose <th>s have no data cells to describe.
        details?.removeAttribute("hidden");

        setText("rounds-final", `Ciphertext: ${fromDigitSymbols(traced.ciphertext)}`);
        setText("rounds-status", "Done.");
      } catch (error) {
        if (!isCurrent()) return;
        setText("rounds-status", (error as Error).message);
      }
    }
  });
}

function wireFailLab(): void {
  const tbody = document.getElementById("fail-eq-tbody");
  const eqTable = document.getElementById("fail-eq-tablewrap");
  wireRevisionedRun({
    buttonId: "fail-eq-run",
    statusId: "fail-eq-status",
    inputIds: ["fail-eq-list", "fail-key", "fail-tweak"],
    outputIds: [],
    clearDerived: () => {
      if (tbody) tbody.textContent = "";
      eqTable?.setAttribute("hidden", "");
    },
    run: async (isCurrent) => {
      try {
        const tweak = parseOptionalHexTweak(getInputValue("fail-tweak"));
        const raw = getInputValue("fail-eq-list");
        const key = await parseAes256Key("fail-key");
        const items = raw
          .split(/[\n,]+/)
          .map((s) => s.trim())
          .filter(Boolean);
        if (items.length === 0) throw new Error("Enter at least one digit string.");

        const results: Array<{ pt: string; ct: string }> = [];
        for (const pt of items) {
          if (!/^\d+$/.test(pt)) throw new Error(`Not digits-only: ${pt}`);
          const ct = fromDigitSymbols(await ff1Encrypt(key, 10, toDigitSymbols(pt), tweak));
          results.push({ pt, ct });
        }
        if (!isCurrent()) return;
        const ctCounts = new Map<string, number>();
        for (const r of results) {
          ctCounts.set(r.ct, (ctCounts.get(r.ct) ?? 0) + 1);
        }
        if (tbody) {
          tbody.innerHTML = results
            .map((r) => {
              const dup = (ctCounts.get(r.ct) ?? 0) > 1;
              const cls = dup ? "leak-row" : "";
              const tag = dup ? `<span class="leak-tag">equality leak</span>` : "";
              return `<tr class="${cls}"><td><code>${escapeHtml(r.pt)}</code></td><td><code>${escapeHtml(r.ct)}</code> ${tag}</td></tr>`;
            })
            .join("");
        }
        // Hidden until it has rows, like #attack-output: a header-only table is
        // a focusable scroll region with nothing in it.
        eqTable?.removeAttribute("hidden");
        const repeatCounts = [...ctCounts.values()].filter((count) => count > 1);
        const repeatedRows = repeatCounts.reduce((total, count) => total + count, 0);
        setText(
          "fail-eq-status",
          `Repeated ciphertext values: ${repeatCounts.length}. Rows with repeated ciphertext: ${repeatedRows} of ${results.length}.`
        );
      } catch (error) {
        if (isCurrent()) setText("fail-eq-status", (error as Error).message);
      }
    }
  });

  wireRevisionedRun({
    buttonId: "fail-av-run",
    statusId: "fail-av-status",
    inputIds: ["fail-av-plain", "fail-key", "fail-tweak"],
    outputIds: ["fail-av-tweak1", "fail-av-tweak2", "fail-av-ct1", "fail-av-ct2"],
    run: async (isCurrent) => {
      try {
        const tweak = parseOptionalHexTweak(getInputValue("fail-tweak"));
        if (tweak.length === 0) throw new Error("Avalanche demo needs a non-empty tweak.");
        const plain = getInputValue("fail-av-plain").trim();
        const key = await parseAes256Key("fail-key");
        if (!/^\d+$/.test(plain) || plain.length < MIN_DECIMAL_LENGTH) {
          throw new Error(`Plaintext must be at least ${MIN_DECIMAL_LENGTH} decimal digits.`);
        }

        const ct1 = fromDigitSymbols(await ff1Encrypt(key, 10, toDigitSymbols(plain), tweak));
        const tweak2 = tweak.slice();
        tweak2[0] ^= 0x01;
        const ct2 = fromDigitSymbols(await ff1Encrypt(key, 10, toDigitSymbols(plain), tweak2));

        if (!isCurrent()) return;
        const diffs = countDiff(ct1, ct2);
        const pct = ((diffs / ct1.length) * 100).toFixed(0);

        setText("fail-av-tweak1", bytesToHex(tweak));
        setText("fail-av-tweak2", bytesToHex(tweak2));
        const ct1El = document.getElementById("fail-av-ct1");
        const ct2El = document.getElementById("fail-av-ct2");
        if (ct1El) ct1El.innerHTML = `<code>${escapeHtml(ct1)}</code>`;
        if (ct2El) ct2El.innerHTML = `<code>${diffMarkup(ct1, ct2)}</code>`;
        setText(
          "fail-av-status",
          `${diffs}/${ct1.length} symbols changed (${pct}%) after flipping one tweak bit. ` +
            `Independent uniform decimal strings differ in 90% of their digits on average. ` +
            `The same output can occur under different tweaks.`
        );
      } catch (error) {
        if (isCurrent()) setText("fail-av-status", (error as Error).message);
      }
    }
  });

  const updateDomain = (): void => {
    const radix = Number(getInputValue("fail-dom-radix"));
    const len = Number(getInputValue("fail-dom-len"));
    if (!Number.isInteger(radix) || radix < 2 || radix > 65536 || !Number.isInteger(len) || len < 2 || len > 64) {
      setText("fail-dom-out", "Enter whole numbers. Radix must be 2–65,536 and length must be 2–64.");
      return;
    }
    const size = BigInt(radix) ** BigInt(len);
    const bits = len * Math.log2(radix);
    const digits = size.toString();
    const sizeStr = size <= 1_000_000_000_000_000n
      ? size.toLocaleString("en-US")
      : `about ${digits[0]}.${digits.slice(1, 3)} × 10^${digits.length - 1}`;
    const budget = size <= BigInt(DEMO_QUERY_BUDGET) ? "Within" : "Outside";
    const gate = size < MIN_DOMAIN_SIZE
      ? "REJECTED by this demo for falling below the proposed FF1 minimum of 1,000,000 in the 2025 second public draft."
      : "Meets the proposed FF1 minimum domain size in the 2025 second public draft. Other parameter requirements still apply.";

    setText(
      "fail-dom-out",
      `radix^length = ${radix}^${len} = ${sizeStr} (≈ 2^${bits.toFixed(1)}). ` +
        `${budget} this lesson’s ${DEMO_QUERY_BUDGET.toLocaleString("en-US")}-query budget. ` +
        `${gate} These limits alone give no security verdict.`
    );
  };
  document.getElementById("fail-dom-radix")?.addEventListener("input", updateDomain);
  document.getElementById("fail-dom-len")?.addEventListener("input", updateDomain);
  updateDomain();
}

/** The exhibit strip under the hero: every exhibit in page order, Challenge last. The last three
 * sections are mounted after the template, by reidentification-ui.ts, swap-or-not-panel.ts and
 * main.ts. */
const EXHIBITS: readonly { id: string; title: string }[] = [
  { id: "mode-scope", title: "Scope" },
  { id: "codebook-attack", title: "Codebook recovery" },
  { id: "start-here", title: "Start here" },
  { id: "use-case-panels", title: "Use-case panels" },
  { id: "feistel-walkthrough", title: "Inside FF1" },
  { id: "failure-lab", title: "Failure Lab" },
  { id: "shape-leakage", title: "Format re-identification" },
  { id: "swap-or-not-contrast", title: "Swap-or-not contrast" },
  { id: "challenge", title: "Challenge" },
];

function template(): string {
  const key = generateRandomKeyHex(32);
  return `
    <a href="#main-content" class="skip-link">Skip to main content</a>
    <main id="main-content" tabindex="-1">
      <div class="hero">
        <button id="theme-toggle" class="theme-toggle" type="button" aria-label="Switch to light mode"></button>
        <header class="cl-hero">
          <div class="cl-hero-main">
            <h1 class="cl-hero-title">Format Ward</h1>
            <p class="cl-hero-sub">Format-Preserving Encryption · FF1 (NIST SP 800-38G) · FF3-1 (draft only, now dropped)</p>
            <p class="cl-hero-desc">Encrypt a value through an AES-driven Feistel network and watch the ciphertext keep the input length and stay within the chosen alphabet. Then compare FF1 with FF3-1, which NIST omitted from its latest revision draft.</p>
          </div>
          <aside class="cl-hero-why" aria-label="Why it matters">
            <span class="cl-hero-why-label">WHY IT MATTERS</span>
            <p class="cl-hero-why-text">Format-preserving encryption can fit a field that checks only length and alphabet. Other requirements, such as a checksum or a business rule, can still reject the ciphertext.</p>
          </aside>
        </header>
        <div class="chip-row" role="list" aria-label="Primitives used">
          <span class="chip category" role="listitem">Format-Preserving Encryption</span>
          <span class="chip" role="listitem">FF1</span>
          <span class="chip" role="listitem">FF3-1</span>
          <span class="chip" role="listitem">AES-256</span>
          <span class="chip" role="listitem">Feistel Network</span>
        </div>
      </div>

      <nav class="exhibit-strip" aria-label="Exhibits">
        <ol role="list">
${EXHIBITS.map((exhibit, index) => `          <li><a class="exhibit-strip-item" href="#${exhibit.id}"><span class="exhibit-strip-num" aria-hidden="true">${String(index + 1).padStart(2, "0")}</span> ${exhibit.title}</a></li>`).join("\n")}
        </ol>
      </nav>

      <section class="scope" id="mode-scope" tabindex="-1" aria-labelledby="scope-heading">
        <h2 id="scope-heading">Scope — FF3-1 never reached a final standard, and that is the lesson</h2>
        <p class="scope-lede">FF3-1 appeared in an earlier draft and never became a final NIST standard.
        The second public draft of Revision 1 keeps FF1 with stricter parameters. FF1 still has small-domain security limits.
        The comparison shows how the two modes preserve format. It does not establish their security for a particular deployment.</p>

        <ol class="scope-timeline">
          <li>
            <span class="scope-when">2016 (updated in August)</span>
            <strong><a href="https://csrc.nist.gov/pubs/sp/800/38/g/upd1/final" target="_blank" rel="noopener">SP 800-38G</a>
            — final, and still the only finished version.</strong>
            Specifies <strong>FF1</strong> and <strong>FF3</strong>. Requires a domain of only
            radix<sup>minlen</sup> &ge; 100, with 1,000,000 merely recommended.
          </li>
          <li>
            <span class="scope-when">2017 &ndash; 2018</span>
            <strong>Research exposes limits on small domains.</strong> Durak and Vaudenay experimentally broke
            original FF3 on small domains. <a href="https://csrc.nist.gov/News/2017/Recent-Cryptanalysis-of-FF3">NIST's 2017 note</a>
            explains that practicality depends on the ciphertext samples available.
            Hoang, Tessaro and Trieu's later study covers FF1 as well as FF3. Its concrete results depend on
            the domain size and the samples and tweaks in the study.
          </li>
          <li>
            <span class="scope-when">February 2019</span>
            <strong>SP 800-38G Rev. 1, initial public draft — FF3-1 is invented.</strong> NIST's answer to
            Durak&ndash;Vaudenay is to shrink FF3's tweak from 64 bits to 56 and rename the result FF3-1.
            Note what that means: <em>FF3-1 has only ever existed inside a draft.</em> It was never published
            in a final NIST standard, so "standards-compliant FF3-1" was never quite a true claim.
          </li>
          <li>
            <span class="scope-when">2021</span>
            <strong>A weakness in FF3-1’s tweak schedule.</strong> Tim Beyne, <em>Linear Cryptanalysis of FF3-1 and FEA</em>
            (CRYPTO 2021), attacks the alternating round-tweak <em>schedule</em> rather than the tweak's size.
            FF3-1 on six-digit decimal values can be distinguished from an ideal tweakable block cipher with
            advantage at least 1/10 in the paper’s chosen-query model. A query count alone gives no elapsed time for a particular device or service. In the paper the Feistel half has size N = 1000, so the domain is
            N<sup>2</sup> = 10<sup>6</sup>: Beyne's worked example sits <em>at</em> the 10<sup>6</sup> floor
            Rev. 1 would later make a requirement, not below it. Shrinking the tweak had patched the wrong
            parameter.
          </li>
          <li class="scope-now">
            <span class="scope-when">3 February 2025</span>
            <strong><a href="https://csrc.nist.gov/pubs/sp/800/38/g/r1/2pd" target="_blank" rel="noopener">SP 800-38G
            Rev. 1, 2nd public draft</a> — FF3 and FF3-1 are removed.</strong>
            NIST's announcement is blunt: <q>The encryption method FF3 is no longer specified</q>, because
            <q>Beyne described a weakness in the tweak schedule that affected both FF3 and FF3-1 but not FF1</q>.
            The draft's abstract now reads <q>This recommendation specifies the FF1 method</q> — singular.
            The same draft makes radix<sup>minlen</sup> &ge; 1,000,000 a <em>requirement</em> rather than a
            recommendation, disallows building the round function from the inverse AES cipher, and disallows
            floating-point arithmetic. Comments closed 4 April 2025. Because Rev. 1 is still a draft, the 2016
            document remains the latest final recommendation. Its inclusion of FF3 predates the research described above.
          </li>
        </ol>

        <h3 class="sub-h">Why small-domain encryption is hard</h3>
        <p>AES gets to be conservative: a 128-bit block, and an adversary who wants the whole codebook needs
        2<sup>128</sup> queries. Format-preserving encryption gives that up by definition — it is a permutation on
        <em>your</em> domain, not on 128-bit blocks. Encrypting a 9-digit identifier means the entire domain is
        10<sup>9</sup> values, about 30 bits. Three consequences follow, and together they are why this family keeps
        breaking:</p>
        <ul class="scope-why">
          <li><strong>The codebook is finite and can be reachable.</strong> Security cannot rest on the domain being
          large, because it is not. An attacker with oracle access to a 5-digit field enumerates all 100,000 values
          and is done — no cryptanalysis required. Rev. 1 promotes the 10<sup>6</sup> floor from advice to a rule,
          but the 2016 recommendation also says to limit attacker guesses. The floor is a minimum parameter rule,
          not a proof that every larger domain defeats enumeration or other attacks.</li>
          <li><strong>Smaller halves give security bounds less room.</strong> In a six-digit decimal
          example each three-digit half has 1,000 values, about 10 bits. A round count alone gives
          no security estimate. The security analysis depends on the half-domain size, the number
          of queries, and which inputs and tweaks the threat model allows. Studies of specific FPE
          modes show why those distinctions matter.</li>
          <li><strong>The tweak schedule is itself an attack surface.</strong> This is the specific thing that killed
          FF3-1, and the part most summaries miss. FF3 and FF3-1 split the tweak into two halves and use them on
          alternating rounds, XORing in only the round number. That regularity lets an attacker line up encryptions
          under <em>related</em> tweaks so that round functions coincide, and Beyne's linear cryptanalysis exploits
          exactly that. FF1 does not share the weakness: it feeds the whole tweak, the round number, and the length
          parameters into every round's PRF input, so different round indices give distinct input encodings. Making the tweak shorter —
          the FF3-1 fix — never addressed the schedule at all, which is why FF3-1 bought only two years.</li>
        </ul>

        <h3 class="sub-h">So what should you actually use?</h3>
        <p>Work backwards from why FPE was reached for in the first place:</p>
        <ul class="scope-why">
          <li><strong>If you can change the schema, do that and use ordinary AEAD.</strong> AES-GCM or
          ChaCha20-Poly1305 provides confidentiality and integrity. FF1 and FF3-1 by themselves provide confidentiality only.</li>
          <li><strong>If you need stable tokens for joins or lookups, use a tokenization vault.</strong> Generate a
          random token, store the token-to-value mapping encrypted, hand out the token. A stable token still reveals
          equality, and security shifts to the vault and its access controls, but a fixed token format can avoid leaking
          the source field's shape. This is what most
          "format-preserving" requirements actually want.</li>
          <li><strong>If you need determinism without a vault, use a deterministic AEAD such as AES-SIV</strong>
          (RFC 5297). It authenticates the ciphertext and associated data. In deterministic mode, repeated plaintext and associated data under the same key produce identical output. Ciphertext length can also reveal plaintext length. Use that mode only when the application can accept this leakage.</li>
          <li><strong>If the format genuinely cannot change, evaluate FF1</strong>, with a domain of at least
          10<sup>6</sup>, distinct per-instance tweaks where the application permits them, and explicit limits on guesses
          and oracle access. FF1 is the only method the 2025 Rev. 1 draft retains. Clearing its parameter floor is
          necessary for conformance to that draft; it does not certify a deployment secure. Do not put FF3 or FF3-1
          in anything new.</li>
        </ul>
      </section>

      <section class="panel attack-lab" id="codebook-attack" aria-labelledby="attack-heading">
        <h2 id="attack-heading">Live: break FF3-1 by codebook recovery</h2>
        <p class="callout">
          This demonstration assumes a toy service that encrypts every requested value in a tiny domain with the same key and tweak. It illustrates the effect of a fixed encryption context and unrestricted access. Real tokenization services can use randomized tokens or different access and rate limits.
        </p>
        <p class="hint">
          <strong>Honest scale and model.</strong> The <em>specific</em> Beyne
          cryptanalysis of FF3-1's alternating tweak schedule needs selected families of tweaks and about
          2<sup>23</sup> chosen queries for its six-digit distinguisher. The paper reports this query count for its model. This exhibit provides no timing benchmark for it. The runnable exhibit below is a separate generic, fixed-tweak codebook
          attack. This page caps that teaching run at 100,000 possible inputs. The draft's
          <em>≥10<sup>6</sup></em> rule is a parameter floor, not a claim that one million queries are universally
          infeasible. Everything below uses the real FF3-1 primitive; nothing is hardcoded.
        </p>
        <p id="htt-boundary" class="hint"><strong>Hoang–Tessaro–Trieu boundary.</strong> Their FF1/FF3 result is a
          parameter-dependent, multi-target known-plaintext message-recovery attack using ciphertexts under many known
          tweaks; its most feasible concrete examples use tiny domains such as 8-bit strings or two decimal digits.
          It is not the fixed-tweak enumeration run here, and it does not establish one million as a sharp security
          threshold. NIST's final 2016 guidance separately recommends limiting the guesses an attacker can make.</p>
        <div class="field">
          <label for="attack-length">Domain: number of decimal digits (radix 10)</label>
          <select id="attack-length">
            <option value="3">3 digits — 1,000 values</option>
            <option value="4" selected>4 digits — 10,000 values</option>
          </select>
        </div>
        <button id="attack-run" type="button">Run the codebook attack</button>
        <p class="status" id="attack-status" role="status" aria-live="polite">Idle.</p>
        <div id="attack-output" class="attack-output" hidden>
          <dl class="attack-rows">
            <div><dt>Defender's secret plaintext</dt><dd id="attack-secret" class="mono">—</dd></div>
            <div><dt>Ciphertext handed to attacker</dt><dd id="attack-target" class="mono">—</dd></div>
            <div><dt>Recovered by codebook (no key)</dt><dd id="attack-recovered" class="mono">—</dd></div>
            <div><dt>Oracle queries spent</dt><dd id="attack-queries" class="mono">—</dd></div>
          </dl>
          <p id="attack-verdict" role="status"></p>
        </div>
        <h3 class="sub-h">Selected domain and published comparison</h3>
        <dl class="attack-rows attack-feasibility">
          <div><dt>Codebook cost (queries = domain size)</dt><dd id="feas-codebook" class="mono">—</dd></div>
          <div><dt>Meets the 2025 draft FF1 minimum of 10<sup>6</sup> values?</dt><dd id="feas-floor" class="mono">—</dd></div>
          <div><dt>Beyne (2021) FF3-1 distinguisher for six decimal digits</dt><dd id="feas-beyne" class="mono">—</dd></div>
        </dl>
      </section>

      <section class="why" aria-label="Glossary">
        <details class="glossary">
          <summary>Glossary — terms used on this page</summary>
          <dl>
            <dt>Radix</dt><dd>Number of distinct symbols in the alphabet (10 for decimal, 26 for lowercase letters, 36 for alphanumeric).</dd>
            <dt>Domain</dt><dd>The set of all length-N strings over the alphabet. Domain size = radix<sup>N</sup>. For a fixed key and tweak, a smaller domain contains fewer values to test.</dd>
            <dt>Tweak</dt><dd>A public, per-context value that diversifies the output without being a secret. Changing the tweak can change the output for the same key and plaintext. Different tweaks can also produce the same ciphertext.</dd>
            <dt>Feistel network</dt><dd>Encryption structure that splits the input into two halves (A | B), applies a keyed round function, swaps, and repeats. Reversible by design.</dd>
            <dt>Round function</dt><dd>The keyed pseudorandom function applied each round. FF1 uses a CBC-MAC-based PRF, then takes the required number of bytes from its output block, adding AES blocks when more than 16 bytes are needed. FF3-1 applies AES to a different round input.</dd>
            <dt>Rounds</dt><dd>FF1 uses 10 rounds. FF3-1 uses 8 rounds with a 56-bit tweak split into two halves.</dd>
            <dt>AES-256</dt><dd>The 256-bit-key block cipher used inside the round function. WebCrypto provides the AES primitive used here.</dd>
            <dt>Equality leak</dt><dd>With the same algorithm, domain, key and tweak, identical plaintexts give identical ciphertexts. Repeated ciphertexts can expose how often values occur in that fixed context.</dd>
          </dl>
        </details>
      </section>

      <section class="refs" aria-label="References and verification status">
        <p class="warning" role="note">Security note: The second public draft retains FF1 and drops FF3 and FF3-1.
        This lesson keeps FF3-1 for historical comparison. The proposed minimum of one million values is a parameter floor.
        The choice to use format-preserving encryption also depends on the data and the system's security requirements.</p>
        <p>Primary sources:
          <a href="https://csrc.nist.gov/pubs/sp/800/38/g/upd1/final" target="_blank" rel="noopener">SP 800-38G (2016, final)</a> ·
          <a href="https://csrc.nist.gov/pubs/sp/800/38/g/r1/2pd" target="_blank" rel="noopener">Draft SP 800-38G Rev. 1, 2nd public draft (Feb 2025)</a> ·
          <a href="https://eprint.iacr.org/2017/521" target="_blank" rel="noopener">Durak &amp; Vaudenay, CRYPTO 2017</a> (breaks FF3) ·
          <a href="https://eprint.iacr.org/2018/556" target="_blank" rel="noopener">Hoang, Tessaro &amp; Trieu, CRYPTO 2018</a> (small domains) ·
          <a href="https://eprint.iacr.org/2021/815" target="_blank" rel="noopener">Beyne, CRYPTO 2021</a> (breaks FF3-1).
        </p>
        <p class="hint">Note on attribution: Durak&ndash;Vaudenay broke FF3, the 64-bit-tweak original. FF3-1 was created
        in response to it, so citing that paper as the reason FF3-1 is unsafe is a common but incorrect shortcut — the
        paper that broke FF3-1 itself is Beyne (2021), and it is a linear attack on the tweak schedule, not a
        differential one.</p>
        <p id="vector-status" aria-live="polite">Checking two published encryption examples…</p>
        <p class="hint">These example outputs check two individual encryptions. The browser demo has no NIST validation.
          The interactive FF3-1 comparison uses AES-256.</p>
      </section>

      <section class="panel start-here" id="start-here" tabindex="-1" aria-labelledby="start-heading">
        <h2 id="start-heading">Start here — the whole idea in one encrypt</h2>
        <p class="callout">Format-Preserving Encryption keeps the <em>shape</em> of a value: a 16-digit input encrypts to a 16-digit output. Enter a fictional 16-digit value, press Encrypt, and compare. No keys or hex to think about yet — those live in the panels below once you have the idea.</p>
        <div class="field">
          <label for="start-plain">A 16-digit number</label>
          <input id="start-plain" type="text" inputmode="numeric" aria-describedby="start-status" autocomplete="off" value="4111 1111 1111 1111" />
        </div>
        <div class="field toggle-field">
          <label class="toggle-label" for="start-tweak-toggle">
            <input id="start-tweak-toggle" type="checkbox" />
            <span>Use the fixed example <em>tweak</em> <span class="hint">(the same public value is reused whenever this box is checked)</span></span>
          </label>
        </div>
        <button id="start-run" type="button">Encrypt (FF1)</button>

        <div class="fpe-compare" aria-live="polite" aria-atomic="true">
          <div class="fpe-col">
            <span class="fpe-col-label">Plaintext</span>
            <output id="start-plain-out" class="fpe-value">—</output>
            <span class="fpe-annot" id="start-plain-annot">16 digits · radix 10</span>
          </div>
          <div class="fpe-arrow" aria-hidden="true">
            <span class="fpe-arrow-glyph">→</span>
            <span class="fpe-arrow-label">FF1 / AES</span>
          </div>
          <div class="fpe-col">
            <span class="fpe-col-label">Ciphertext</span>
            <output id="start-cipher-out" class="fpe-value">—</output>
            <span class="fpe-annot" id="start-cipher-annot">press Encrypt</span>
          </div>
        </div>
        <p class="fpe-verdict" id="start-verdict">
          <span id="start-shape-badge" class="shape-badge shape-idle">Shape not checked</span>
          <span id="start-luhn-badge" class="shape-badge shape-idle">Luhn not checked</span>
        </p>
        <p class="hint" id="start-luhn-scope">Luhn checks a checksum. Either value can pass or fail, and a pass gives no evidence that a payment account exists.</p>
        <p class="status" id="start-status" role="status" aria-live="polite">Idle.</p>
        <details class="advanced-details">
          <summary>Advanced — keys, FF3-1, and tweak-hex fields</summary>
          <p class="callout">The four use-case panels below expose the full machinery: your own AES-256 key, the FF1 tweak as raw hex, and the FF3-1 variant with its fixed 14-hex-char tweak. The on-ramp uses the same FF1 primitive with a demo key and your choice of the empty tweak or a fixed example tweak.</p>
        </details>
      </section>

      <section class="grid" id="use-case-panels" tabindex="-1" aria-label="Interactive panels">

        <article class="panel" aria-labelledby="panel1-heading">
          <h3 id="panel1-heading">Panel 1 — Payment Card Format and Checksum</h3>
          <p class="callout" id="cc-scope">Use invented values only. This demo shows reversible encryption and separate Luhn checks.
            PCI DSS scope depends on the actual implementation. See the <a href="https://www.pcisecuritystandards.org/faqs/1117/">PCI SSC guidance</a>.</p>
          <div class="field">
            <label for="cc-plain">16-digit classroom value</label>
            <input id="cc-plain" type="text" inputmode="numeric" autocomplete="off" aria-describedby="cc-scope" value="4111111111111111" />
            <p id="cc-plain-error" class="hint" hidden>Enter 16 digits. Spaces and hyphens are allowed between groups.</p>
          </div>
          <div class="field">
            <label for="cc-key">AES-256 Key (hex)</label>
            <div class="inline">
              <input id="cc-key" type="text" spellcheck="false" autocomplete="off" value="${key}" />
              <button id="cc-key-gen" type="button" aria-label="Generate new AES-256 key for credit card panel">Generate</button>
            </div>
            <p class="status" id="cc-key-status" role="status"></p>
          </div>
          <div class="field">
            <label for="cc-ff1-tweak">FF1 tweak (hex)</label>
            <input id="cc-ff1-tweak" type="text" spellcheck="false" autocomplete="off" value="${DEFAULT_FF1_TWEAK}" />
          </div>
          <div class="field">
            <label for="cc-ff3-tweak">FF3-1 tweak (hex, 14 chars)</label>
            <input id="cc-ff3-tweak" type="text" spellcheck="false" autocomplete="off" value="${DEFAULT_FF3_1_TWEAK}" />
          </div>
          <button id="cc-run" type="button">Encrypt + Decrypt</button>
          <div class="results" role="region" aria-label="Card format results">
            <p>FF1 ciphertext: <strong><span id="cc-ff1-out">-</span></strong> (<span id="cc-ff1-luhn">-</span>)</p>
            <p>FF3-1 ciphertext: <strong><span id="cc-ff3-out">-</span></strong> (<span id="cc-ff3-luhn">-</span>)</p>
            <p>Round-trip: <span id="cc-roundtrip">-</span></p>
          </div>
          <p class="status" id="cc-status" role="status" aria-live="polite">Idle.</p>
        </article>

        <article class="panel" aria-labelledby="panel2-heading">
          <h3 id="panel2-heading">Panel 2 — SSN / Phone / Postal Code</h3>
          <p class="callout">Compare how FF1 retains the separators in these example formats. Use invented values only.</p>
          <div class="field">
            <label for="mask-format">Format</label>
            <select id="mask-format">
              <option value="ssn">SSN (XXX-XX-XXXX)</option>
              <option value="phone">US Phone (XXX-XXX-XXXX)</option>
              <option value="zip">ZIP (XXXXX) — below the Rev. 1 domain floor</option>
            </select>
          </div>
          <p class="callout">Five decimal digits give 10<sup>5</sup> = 100,000 possible strings. This clears the
          numerical minimum of 100 in the original 2016 recommendation. The 2025 second public draft raises the FF1
          minimum to <strong>1,000,000</strong>. This lesson applies the proposed floor and intentionally refuses the ZIP example.
          Fixed padding still represents at most 100,000 distinct ZIP strings. If a design needs to protect a standalone ZIP,
          assess a different data protection design.</p>
          <div class="field">
            <label for="mask-plain">Value</label>
            <input id="mask-plain" type="text" inputmode="text" autocomplete="off" aria-describedby="mask-plain-help" value="123-45-6789" />
            <p class="hint" id="mask-plain-help">Outer whitespace is ignored. The format check uses the digits and separators inside it.</p>
          </div>
          <div class="field">
            <label for="mask-key">AES-256 Key (hex)</label>
            <div class="inline">
              <input id="mask-key" type="text" spellcheck="false" autocomplete="off" value="${key}" />
              <button id="mask-key-gen" type="button" aria-label="Generate new AES-256 key for masked format panel">Generate</button>
            </div>
          </div>
          <div class="field">
            <label for="mask-tweak">FF1 tweak (hex)</label>
            <input id="mask-tweak" type="text" spellcheck="false" autocomplete="off" value="${DEFAULT_FF1_TWEAK}" />
          </div>
          <button id="mask-run" type="button">Encrypt + Decrypt</button>
          <div class="results" role="region" aria-label="Masked format results">
            <p>Format mask: <strong><span id="mask-mask">-</span></strong> <span class="hint">(E&nbsp;=&nbsp;encrypted digit)</span></p>
            <p>Ciphertext: <strong><span id="mask-out">-</span></strong></p>
            <p>Decrypted: <strong><span id="mask-back">-</span></strong></p>
          </div>
          <p class="status" id="mask-status" role="status" aria-live="polite">Idle.</p>
        </article>

        <article class="panel" aria-labelledby="panel3-heading">
          <h3 id="panel3-heading">Panel 3 — FF1 vs FF3-1 Comparison</h3>
          <p class="callout"><strong>The 2025 second public draft retains FF1 and drops FF3-1. The 2016 final recommendation specifies FF1 and the original FF3. This comparison keeps FF3-1 as a historical exhibit.</strong> Run both and compare the output lengths and alphabets. That checks format preservation for this input. Both outputs can look plausible regardless of the scheme's security.</p>
          <p class="callout">Round structure, and why it matters: FF1 uses 10 rounds and mixes the full tweak, the
          round number, and the length parameters into every round's PRF input. FF3-1 uses 8 rounds and splits a
          56-bit tweak into two 28-bit halves used on alternating rounds, XORing in only the round index. That
          alternating schedule is the structure Beyne's linear cryptanalysis attacks.</p>
          <div class="field">
            <label for="cmp-plain">Plaintext (${MIN_DECIMAL_LENGTH}–${MAX_FF3_1_DECIMAL_LENGTH} digits)</label>
            <input id="cmp-plain" type="text" inputmode="numeric" autocomplete="off" value="890121234567890000" aria-describedby="cmp-plain-limits" />
            <p id="cmp-plain-limits" class="hint">Six decimal digits give one million possible values. The 56-digit upper limit comes from historical FF3-1. Its 96-bit field for each half can hold every 28-digit decimal value. Some 29-digit values exceed it.</p>
          </div>
          <div class="field">
            <label for="cmp-key">AES-256 Key (hex)</label>
            <div class="inline">
              <input id="cmp-key" type="text" spellcheck="false" autocomplete="off" value="${key}" />
              <button id="cmp-key-gen" type="button" aria-label="Generate new AES-256 key for comparison panel">Generate</button>
            </div>
          </div>
          <div class="field">
            <label for="cmp-ff1-tweak">FF1 tweak (hex)</label>
            <input id="cmp-ff1-tweak" type="text" spellcheck="false" autocomplete="off" value="${DEFAULT_FF1_TWEAK}" />
          </div>
          <div class="field">
            <label for="cmp-ff3-tweak">FF3-1 tweak (hex, 14 chars)</label>
            <input id="cmp-ff3-tweak" type="text" spellcheck="false" autocomplete="off" value="${DEFAULT_FF3_1_TWEAK}" />
          </div>
          <button id="cmp-run" type="button">Run Comparison</button>
          <div class="results" role="region" aria-label="Format comparison results">
            <p>FF1 output: <strong><span id="cmp-ff1-out">-</span></strong> <span class="timing" id="cmp-ff1-time">-</span></p>
            <p>FF3-1 output: <strong><span id="cmp-ff3-out">-</span></strong> <span class="timing" id="cmp-ff3-time">-</span></p>
          </div>
          <p id="cmp-timing-scope">Each time is one encryption in this browser with the current inputs. Device, browser and run conditions affect it. A speed comparison requires repeated measurements under controlled conditions.</p>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Security comparison table">
            <table>
              <caption class="sr-only">Security comparison of FF1, FF3 and FF3-1</caption>
              <thead>
                <tr><th scope="col">Algorithm</th><th scope="col">2025 revision draft</th><th scope="col">Research finding</th></tr>
              </thead>
              <tbody>
                <tr><td>FF1</td><td>Retained</td><td>The 10<sup>6</sup> minimum is a parameter floor, not a security guarantee. Hoang&ndash;Tessaro&ndash;Trieu analyze parameter-dependent, multi-target known-plaintext recovery under many known tweaks; their paper does not classify every domain on either side of that floor.</td></tr>
                <tr><td>FF3</td><td>Dropped</td><td>Message recovery in about N<sup>11/6</sup> chosen plaintexts, N<sup>5</sup> time (Durak &amp; Vaudenay, 2017).</td></tr>
                <tr><td>FF3-1</td><td>Dropped</td><td>Beyne (2021) distinguishes a 10<sup>6</sup>-value domain (Feistel half N = 1000) from an ideal tweakable cipher with advantage &ge; 1/10 in about 2<sup>23</sup> queries. The paper reports partial message recovery as a separate result.</td></tr>
              </tbody>
            </table>
          </div>
          <p class="status" id="cmp-status" role="status" aria-live="polite">Idle.</p>
        </article>

        <article class="panel" aria-labelledby="panel4-heading">
          <h3 id="panel4-heading">Panel 4 — Custom Alphabet</h3>
          <p class="callout">Use case: encrypted usernames, token generation, obfuscated IDs.</p>
          <div class="field">
            <label for="custom-alphabet">Alphabet (one Unicode code point per symbol)</label>
            <input id="custom-alphabet" type="text" spellcheck="false" autocomplete="off" value="abcdefghijklmnopqrstuvwxyz0123456789" />
          </div>
          <div class="field">
            <label for="custom-plain">Plaintext</label>
            <input id="custom-plain" type="text" spellcheck="false" autocomplete="off" value="alice2026" />
          </div>
          <div class="field">
            <label for="custom-key">AES-256 Key (hex)</label>
            <div class="inline">
              <input id="custom-key" type="text" spellcheck="false" autocomplete="off" value="${key}" />
              <button id="custom-key-gen" type="button" aria-label="Generate new AES-256 key for custom alphabet panel">Generate</button>
            </div>
          </div>
          <div class="field">
            <label for="custom-tweak">FF1 tweak (hex)</label>
            <input id="custom-tweak" type="text" spellcheck="false" autocomplete="off" value="${DEFAULT_FF1_TWEAK}" />
          </div>
          <button id="custom-run" type="button">Encrypt + Decrypt</button>
          <div class="results" aria-live="polite" aria-atomic="true">
            <p>Ciphertext: <strong><output class="custom-symbol-text" id="custom-out">-</output></strong></p>
            <p>Decrypted: <strong><output class="custom-symbol-text" id="custom-back">-</output></strong></p>
            <p>Code point counts: plaintext <output id="custom-len">-</output>,
              ciphertext <output id="custom-cipher-len">-</output>,
              decrypted <output id="custom-back-len">-</output>.</p>
          </div>
          <p class="status" id="custom-status" role="status" aria-live="polite">Idle.</p>
        </article>

      </section>

      <section class="panel walkthrough" id="feistel-walkthrough" tabindex="-1" aria-labelledby="rounds-heading">
        <h2 id="rounds-heading">Inside FF1 — Feistel Round Walkthrough</h2>
        <p class="callout">FF1 is a 10-round Feistel network. FF1 splits the input into halves <strong>A | B</strong> once. Each round derives <strong>Y</strong> using the current <strong>B</strong>, moves that <strong>B</strong> to the left, and puts <code>(A + Y) mod radix<sup>m</sup></code> on the right. This panel runs a real encryption and shows the state after every round so you can watch the mixing happen.</p>
        <div class="field">
          <label for="rounds-plain">Plaintext (at least ${MIN_DECIMAL_LENGTH} digits)</label>
          <input id="rounds-plain" type="text" inputmode="numeric" autocomplete="off" value="0123456789" />
        </div>
        <div class="field">
          <label for="rounds-key">AES-256 Key (hex)</label>
          <div class="inline">
            <input id="rounds-key" type="text" spellcheck="false" autocomplete="off" value="2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f7f036d6f04fc6a94" />
            <button id="rounds-key-gen" type="button" aria-label="Generate new AES-256 key for round walkthrough">Generate</button>
          </div>
        </div>
        <div class="field">
          <label for="rounds-tweak">FF1 tweak (hex)</label>
          <input id="rounds-tweak" type="text" spellcheck="false" autocomplete="off" value="39383736353433323130" />
        </div>
        <button id="rounds-run" type="button">Trace Rounds</button>
        <p id="rounds-split" class="hint">Click <em>Trace Rounds</em> to populate the walkthrough.</p>
        <dl class="param-gloss" id="rounds-param-gloss" aria-label="What the split parameters mean">
          <div><dt>n</dt><dd>total length (number of symbols)</dd></div>
          <div><dt>u</dt><dd>size of the left half A</dd></div>
          <div><dt>v</dt><dd>size of the right half B</dd></div>
          <div><dt>m</dt><dd>the result width for this round, u at even indices and v at odd indices</dd></div>
          <div><dt>b</dt><dd>fixed byte width for B, sized for up to v symbols</dd></div>
          <div><dt>d</dt><dd>length of the AES-derived byte string S, interpreted as Y</dd></div>
        </dl>

        <div class="feistel-stage" role="group" aria-labelledby="feistel-stage-heading">
          <h3 class="sub-h" id="feistel-stage-heading">Watch the swap</h3>
          <p class="callout">In the next state, the old <strong>B</strong> is on the left and <code>(A + Y) mod r<sup>m</sup></code> is on the right. Step through all ten rounds. The table uses the specification’s index <code>i</code>, which starts at zero.</p>
          <div class="feistel-boxes" role="group" aria-label="Feistel half state">
            <div class="feistel-half" id="feistel-a">
              <span class="feistel-half-label">A (left)</span>
              <span class="feistel-half-val" id="feistel-a-val">—</span>
            </div>
            <span class="feistel-op" aria-hidden="true">|</span>
            <div class="feistel-half" id="feistel-b">
              <span class="feistel-half-label">B (right)</span>
              <span class="feistel-half-val" id="feistel-b-val">—</span>
            </div>
          </div>
          <div class="feistel-controls">
            <button id="feistel-prev" type="button" class="mini-btn" disabled>◀ Prev</button>
            <button id="feistel-play" type="button" class="mini-btn" disabled>▶ Play</button>
            <button id="feistel-next" type="button" class="mini-btn" disabled>Next ▶</button>
            <span class="feistel-step-label" id="feistel-step-label" role="status" aria-live="polite">round —</span>
          </div>
        </div>

        <div class="round-zoom" role="group" aria-labelledby="round-zoom-heading">
          <h3 class="sub-h" id="round-zoom-heading">Zoom into one round — where Y comes from</h3>
          <p class="callout">The table below reports Y as a big integer. Here is how that number is actually produced for a single round, step by step. Pick a round to expand:</p>
          <div class="field round-zoom-picker">
            <label for="round-zoom-select">Expand round</label>
            <select id="round-zoom-select" disabled>
              <option value="">— trace first —</option>
            </select>
          </div>
          <div id="round-zoom-body" class="round-zoom-body" aria-live="polite"></div>
        </div>

        <details class="rounds-table-details" id="rounds-table-details" hidden>
          <summary>Full round table (all 10 rounds)</summary>
        <div class="table-wrap" tabindex="0" role="region" aria-label="FF1 round-by-round state">
          <table class="rounds-table">
            <caption class="sr-only">FF1 Feistel rounds</caption>
            <thead>
              <tr>
                <th scope="col">i</th>
                <th scope="col">m</th>
                <th scope="col">A (left)</th>
                <th scope="col">B (round-fn input)</th>
                <th scope="col">Y (round output)</th>
                <th scope="col">new B = (A+Y) mod r<sup>m</sup></th>
                <th scope="col">After swap (A | B)</th>
              </tr>
            </thead>
            <tbody id="rounds-tbody"></tbody>
          </table>
        </div>
        </details>
        <p id="rounds-final" class="status" role="status" aria-live="polite">Ciphertext: -</p>
        <p class="status" id="rounds-status" role="status" aria-live="polite">Idle.</p>
      </section>

      <section class="panel fail-lab" id="failure-lab" tabindex="-1" aria-labelledby="fail-heading">
        <h2 id="fail-heading">Failure Lab — Why FPE Still Leaks</h2>
        <p class="callout">FPE preserves the input format. Reusing a key and tweak exposes repeated values. Here you can count those repeats, compare two encryptions with different tweaks, and check the domain against the proposed FF1 minimum of 1,000,000.</p>

        <div class="field">
          <label for="fail-key">Shared AES-256 Key (hex)</label>
          <div class="inline">
            <input id="fail-key" type="text" spellcheck="false" autocomplete="off" />
            <button id="fail-key-gen" type="button" aria-label="Generate new AES-256 key for failure lab">Generate</button>
          </div>
        </div>
        <div class="field">
          <label for="fail-tweak">Shared FF1 tweak (hex)</label>
          <input id="fail-tweak" type="text" spellcheck="false" autocomplete="off" value="39383736353433323130" />
        </div>

        <h3 class="sub-h">1. Equality leak — same plaintext → same ciphertext</h3>
        <p class="callout">FPE is deterministic on (key, tweak). If you re-use both across a dataset, repeated values stay visibly repeated. An observer can count how often a ciphertext appears. Matching a frequency to a particular plaintext value requires additional information.</p>
        <div class="field">
          <label for="fail-eq-list">Plaintexts (one per line, at least ${MIN_DECIMAL_LENGTH} digits each)</label>
          <!-- Six digits, not four: this lab's FF1 enforces the Rev. 1 floor of
               radix^len >= 10^6, so 4-digit samples made the exhibit's own
               default input unrunnable ("Domain too small"). 10^6 clears the
               floor exactly and the duplicates still leak. -->
          <textarea id="fail-eq-list" rows="5" spellcheck="false" autocomplete="off">111111
222222
111111
333333
222222</textarea>
        </div>
        <button id="fail-eq-run" type="button">Encrypt all (same key + tweak)</button>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Equality leak results" id="fail-eq-tablewrap" hidden>
          <table>
            <thead><tr><th scope="col">Plaintext</th><th scope="col">Ciphertext</th></tr></thead>
            <tbody id="fail-eq-tbody"></tbody>
          </table>
        </div>
        <p class="status" id="fail-eq-status" role="status" aria-live="polite">Idle.</p>

        <h3 class="sub-h">2. One tweak bit and the output digits</h3>
        <p class="callout">Compare two encryptions with the same plaintext and key. The second tweak flips the low bit of the first byte shown in hexadecimal. For example, <code>123456</code> becomes <code>133456</code>.
        For two independently uniform decimal strings, the expected fraction of changed digits is
        <strong>90%</strong>. A single pair can differ from that reference. This example counts digits
        and does not test security.</p>
        <div class="field">
          <label for="fail-av-plain">Plaintext (at least ${MIN_DECIMAL_LENGTH} digits)</label>
          <input id="fail-av-plain" type="text" inputmode="numeric" autocomplete="off" value="987654321098" />
        </div>
        <button id="fail-av-run" type="button">Compare tweaks</button>
        <div class="results" aria-live="polite" aria-atomic="true">
          <p>Tweak A: <code><output id="fail-av-tweak1">-</output></code></p>
          <p>Ciphertext A: <span id="fail-av-ct1">-</span></p>
          <p>Tweak B: <code><output id="fail-av-tweak2">-</output></code> <span class="hint">(low bit of the first byte flipped)</span></p>
          <p>Ciphertext B: <span id="fail-av-ct2">-</span> <span class="hint">(underlined digits changed)</span></p>
        </div>
        <p class="status" id="fail-av-status" role="status" aria-live="polite">Idle.</p>

        <h3 class="sub-h">3. Domain calculator — when the domain is the attack surface</h3>
        <p class="callout">FPE inherits the domain it preserves. A 4-digit PIN has only 10,000 possible values — an attacker who can query the encrypt oracle once per value owns the entire codebook. This calculator compares domain size with the lesson’s query budget and the draft’s minimum size.</p>
        <div class="inline-fields">
          <div class="field">
            <label for="fail-dom-radix">Radix</label>
            <input id="fail-dom-radix" type="number" min="2" max="65536" value="10" />
          </div>
          <div class="field">
            <label for="fail-dom-len">Length</label>
            <input id="fail-dom-len" type="number" min="2" max="64" value="4" />
          </div>
        </div>
        <p id="fail-dom-out" class="status" role="status" aria-live="polite">-</p>
      </section>

    </main>
  `;
}

function renderFeasibility(length: number): void {
  const f = feasibility(10, length);
  const nf = new Intl.NumberFormat("en-US");
  setText(
    "feas-codebook",
    `${nf.format(f.codebookQueries)} queries — ${f.codebookWithinDemoBudget ? "within" : "outside"} this demo's ${nf.format(f.demoQueryBudget)}-query run budget`,
  );
  setText(
    "feas-floor",
    f.meetsNistFloor
      ? `yes (${nf.format(f.domainSize)} ≥ ${nf.format(f.nistFloor)})`
      : `NO — ${nf.format(f.domainSize)} is below the proposed FF1 minimum of ${nf.format(f.nistFloor)} values.`,
  );
  setText("feas-beyne", `≈ ${nf.format(f.beyneQueries)} chosen queries (2^23) for distinguishing advantage of at least 0.1 in the paper's model. Published estimate only.`);
}

function wireCodebookAttack(): void {
  const lengthSelect = document.getElementById("attack-length") as HTMLSelectElement | null;
  const button = document.getElementById("attack-run") as HTMLButtonElement | null;
  const output = document.getElementById("attack-output");

  const currentLength = (): number => Number.parseInt(lengthSelect?.value ?? "4", 10);
  renderFeasibility(currentLength());
  lengthSelect?.addEventListener("change", () => renderFeasibility(currentLength()));

  button?.addEventListener("click", async () => {
    const length = currentLength();
    disableButton("attack-run");
    setText("attack-status", `Building the codebook over ${new Intl.NumberFormat("en-US").format(10 ** length)} values…`);
    try {
      const r = await runCodebookAttack(10, length);
      if (output) output.hidden = false;
      setText("attack-secret", r.secret);
      setText("attack-target", r.target);
      setText("attack-recovered", r.recovered ?? "(not found)");
      setText("attack-queries", new Intl.NumberFormat("en-US").format(r.queries));
      const verdict = document.getElementById("attack-verdict");
      if (verdict) {
        if (r.recovered_ok) {
          verdict.className = "attack-verdict leaked";
          verdict.setAttribute("data-verdict", "recovered");
          verdict.textContent =
            "BROKEN IN THIS MODEL — the secret plaintext was recovered with no key by fixed-tweak oracle enumeration. The 10^6 rule is a minimum parameter floor, not a sharp security threshold; limiting oracle access and guesses still matters.";
        } else {
          verdict.className = "attack-verdict";
          verdict.setAttribute("data-verdict", "failed");
          verdict.textContent = "The codebook did not resolve the target (unexpected).";
        }
      }
      setText("attack-status", "Done.");
    } catch (err) {
      setText("attack-status", `Attack error: ${(err as Error).message}`);
    } finally {
      enableButton("attack-run");
    }
  });
}

export function initUI(): void {
  const app = document.getElementById("app");
  if (!app) {
    throw new Error("Missing #app root element.");
  }

  app.innerHTML = template();
  setInputValue("fail-key", generateRandomKeyHex(32));
  wireKeyGenerators();
  wireStartHere();
  wirePanel1();
  wirePanel2();
  wirePanel3();
  wirePanel4();
  wireRoundsPanel();
  wireFailLab();
  wireCodebookAttack();
  runVectorSmokeCheck();
}
