/**
 * The Challenge texts a student reads: the page and the take-home kit must say the same
 * thing, and every fact a program needs must be on the page.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { MR_SPECS, type MrConstruction } from './challenge/mr-challenge';
import { mrExercises, PYTHON_LHR_FF3_ATTACK, PYTHON_LHR_XOR_ATTACK, PYTHON_STARTER } from './student-challenge';

const kit = (path: string) => readFileSync(`python/${path}`, 'utf8');
const CONSTRUCTIONS: Record<string, MrConstruction> = {
  'mr-feistel-ideal': 'feistel-ideal',
  'mr-ff3-1': 'ff3-1',
  'mr-random-permutation': 'random-perm',
  'mr-swap-or-not': 'swap-or-not',
};

describe('Challenge texts', () => {
  it('the page shows the same Python starter and worked programs as the kit', () => {
    expect(PYTHON_STARTER).toBe(kit('starters/recover.py'));
    expect(PYTHON_LHR_XOR_ATTACK).toBe(kit('solutions/warmup_xor.py'));
    expect(PYTHON_LHR_FF3_ATTACK).toBe(kit('solutions/left_half_recovery.py'));
    expect(PYTHON_STARTER).toContain('# TODO');
  });

  it('the Python starter, the API hint and every card say which ciphertext belongs to which message', () => {
    expect(PYTHON_STARTER).toContain("ciphertexts[2 * t] is the\n    #                          ciphertext of X'");
    expect(PYTHON_STARTER).toContain('ciphertexts[2 * t + 1] is the\n    #                          ciphertext of the target X');
    expect(PYTHON_STARTER).toContain('left = code >> half_bits');
    for (const exercise of mrExercises) {
      expect(exercise.python?.apiHint).toContain('ciphertexts[2 * t] is the ciphertext of X′ under tweak t, and ciphertexts[2 * t + 1] is the ciphertext of the target X');
      expect(exercise.card?.budget).toContain('ciphertexts[2t] belongs to X′ and ciphertexts[2t + 1] to X');
    }
  });

  it('every card states its own budget and message size', () => {
    expect(mrExercises.map((exercise) => exercise.id)).toEqual(Object.keys(CONSTRUCTIONS));
    for (const exercise of mrExercises) {
      const spec = MR_SPECS[CONSTRUCTIONS[exercise.id]];
      expect(exercise.card?.budget).toContain(`1 ≤ q ≤ ${spec.maxTweaks}.`);
      expect(exercise.card?.budget).toContain(`a ${spec.domainBits}-bit code with the left half in the high ${spec.halfBits} bits`);
      expect(exercise.card?.budget.includes('the key,')).toBe(exercise.id === 'mr-ff3-1');
    }
  });

  it('the wrong-group extension really swaps addition for xor', () => {
    const ff3 = mrExercises.find((exercise) => exercise.id === 'mr-ff3-1')!;
    const extension = ff3.worked?.extension?.pythonSource ?? '';
    expect(extension).not.toBe(PYTHON_LHR_FF3_ATTACK);
    expect(extension).toContain('vote = target_cipher_left ^ known_cipher_left ^ known_left');
  });

  it('student texts name papers by their authors, not by catalog numbers, and point at the table above', () => {
    const visible = JSON.stringify(mrExercises.map(({ label, description, inputHint, apiHint, python, worked, metric }) =>
      ({ label, description, inputHint, apiHint, python, worked, metric })));
    expect(visible).not.toMatch(/\bCL\d+/);
    expect(visible).not.toContain('per-game records in your export');
    const swap = mrExercises.find((exercise) => exercise.id === 'mr-swap-or-not')!;
    expect(swap.worked?.explanation).toContain('table above this Challenge');
  });
});
