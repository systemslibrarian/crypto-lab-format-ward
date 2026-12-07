// Expected values come from an independent Python computation (brief §3 method).
import { describe, expect, it } from "vitest";
import { swapOrNotRow } from "./swap-or-not-panel";

describe("swap-or-not contrast panel", () => {
  it("matches the independent computation at 1, 4, 16 and 108 rounds", () => {
    const one = swapOrNotRow(1);
    expect(one.target).toBeCloseTo(0.5625, 6);
    expect(one.bestOther).toBeCloseTo(0.21875, 6);
    const four = swapOrNotRow(4);
    expect(four.target).toBeCloseTo(0.299829, 6);
    expect(four.bestOther).toBeCloseTo(0.270675, 6);
    const sixteen = swapOrNotRow(16);
    expect(sixteen.target).toBeCloseTo(0.266683, 6);
    expect(sixteen.bestOther).toBeCloseTo(0.266669, 6);
    const full = swapOrNotRow(108);
    expect(full.target).toBeCloseTo(4 / 15, 9);
    expect(full.bestOther).toBeCloseTo(4 / 15, 9);
    expect(full.bound * 8192).toBeLessThan(0.004);
  });
});
