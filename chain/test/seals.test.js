const { expect } = require("chai");
const { ethers } = require("hardhat");

const h = (s) => ethers.sha256(ethers.toUtf8Bytes(s));
const ROOT = h("root"), KEY = h("key"), ZERO = ethers.ZeroHash;

describe("PennyvitreSeals", () => {
  let seals, a, b;
  beforeEach(async () => {
    [a, b] = await ethers.getSigners();
    seals = await (await ethers.getContractFactory("PennyvitreSeals")).deploy();
  });

  it("starts empty", async () => {
    expect(await seals.count()).to.equal(0n);
    const f = await seals.find(ROOT, KEY, 16);
    expect(f.found).to.equal(false);
    await expect(seals.at(0)).to.be.revertedWithCustomError(seals, "OutOfRange");
  });

  it("anchors a seal and reads it back", async () => {
    const tx = await seals.connect(b).anchor(ROOT, KEY, 16);
    const block = await ethers.provider.getBlock((await tx.wait()).blockNumber);
    await expect(tx).to.emit(seals, "Anchored").withArgs(0n, ROOT, KEY, b.address, 16, block.timestamp);
    expect(await seals.count()).to.equal(1n);
    const f = await seals.find(ROOT, KEY, 16);
    expect([f.found, f.index, f.by, f.time]).to.deep.equal([true, 0n, b.address, BigInt(block.timestamp)]);
    const x = await seals.at(0);
    expect([x.root, x.key, x.by, x.time, x[4]]).to.deep.equal([ROOT, KEY, b.address, BigInt(block.timestamp), 16n]);
  });

  it("refuses the same seal twice, from anyone, and says when it was first anchored", async () => {
    await seals.anchor(ROOT, KEY, 16);
    const first = (await seals.at(0)).time;
    await expect(seals.connect(b).anchor(ROOT, KEY, 16)).to.be.revertedWithCustomError(seals, "AlreadyAnchored").withArgs(0n, first);
    expect(await seals.count()).to.equal(1n);
  });

  it("treats a different key or entry count as a different seal", async () => {
    await seals.anchor(ROOT, KEY, 16);
    await seals.anchor(ROOT, h("other key"), 16);
    await seals.anchor(ROOT, KEY, 17);
    expect(await seals.count()).to.equal(3n);
    expect((await seals.find(ROOT, KEY, 17)).index).to.equal(2n);
    expect((await seals.find(ROOT, KEY, 18)).found).to.equal(false);
  });

  it("refuses empty values", async () => {
    await expect(seals.anchor(ZERO, KEY, 1)).to.be.revertedWithCustomError(seals, "ZeroRoot");
    await expect(seals.anchor(ROOT, ZERO, 1)).to.be.revertedWithCustomError(seals, "ZeroKey");
    await expect(seals.anchor(ROOT, KEY, 0)).to.be.revertedWithCustomError(seals, "NoEntries");
  });

  it("cannot receive funds and has no owner or fee", async () => {
    await expect(a.sendTransaction({ to: await seals.getAddress(), value: 1n })).to.be.reverted;
    await expect(seals.anchor(ROOT, KEY, 1, { value: 1n })).to.be.reverted;
    const names = seals.interface.fragments.filter((f) => f.type === "function").map((f) => f.name).sort();
    expect(names).to.deep.equal(["anchor", "at", "count", "find", "idOf"]);
  });

  it("matches the id the site computes", async () => {
    const id = ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(["bytes32", "bytes32", "uint32"], [ROOT, KEY, 16]));
    expect(await seals.idOf(ROOT, KEY, 16)).to.equal(id);
  });

  it("costs little gas", async () => {
    const r = await (await seals.anchor(ROOT, KEY, 16)).wait();
    const r2 = await (await seals.anchor(h("r2"), KEY, 16)).wait();
    console.log("      gas: first anchor", r.gasUsed.toString(), "later anchor", r2.gasUsed.toString());
    expect(r2.gasUsed).to.be.lessThan(160000n);
  });
});
