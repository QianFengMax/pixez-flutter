#!/usr/bin/env node
/**
 * Force ANGLE's DirectComposition present path in a Flutter Windows engine.
 *
 * Flutter's Windows embedder builds its EGL window surface without
 * EGL_DIRECT_COMPOSITION_ANGLE, so ANGLE takes NativeWindow11Win32's
 * CreateSwapChainForHwnd + DXGI_SWAP_EFFECT_SEQUENTIAL (blt-model) path.
 * On the Adreno 740 WDDM driver that path presents frames the compositor
 * never shows: the window stays black although PresentMon reports composed
 * frames and GPU work. ANGLE does ship the DirectComposition/flip-model path
 * (CreateTargetForHwnd + CreateSwapChainForComposition) but only selects it
 * when mDirectComposition is true.
 *
 * This flips exactly that branch: the "if (mDirectComposition)" CBZ that
 * guards the DComp setup becomes a NOP.
 *
 * Idempotent, verifies the result, and refuses anything it does not recognise.
 *
 * usage: node patch-angle-dcomp.mjs <path to flutter_windows.dll>
 */
import { readFileSync, writeFileSync } from 'node:fs';

const ADRP_MASK = 0x9f000000;
const ADRP_VAL = 0x90000000;
const ADD_MASK = 0xffc00000;
const ADD_VAL = 0x91000000;
const CBZ_MASK = 0x7f000000;
const CBZ_VAL = 0x34000000;
const LDRB_W8_M10 = 0x39404008; // ldrb w8, [x0, #0x10]  reads mDirectComposition
const NOP = 0xd503201f;

function fail(msg) {
  console.error('patch-angle-dcomp: ' + msg);
  process.exit(1);
}

const path = process.argv[2];
if (!path) fail('usage: node patch-angle-dcomp.mjs <flutter_windows.dll>');

const buf = readFileSync(path);
const u32 = (off) => buf.readUInt32LE(off);

const eLfanew = buf.readInt32LE(0x3c);
if (u32(eLfanew) !== 0x00004550) fail(path + ': not a PE file');
const coff = eLfanew + 4;
const machine = buf.readUInt16LE(coff);
if (machine !== 0xaa64) {
  fail(path + ': not native ARM64 (machine=0x' + machine.toString(16) + ')');
}
const nsec = buf.readUInt16LE(coff + 2);
const optSize = buf.readUInt16LE(coff + 16);
const secTable = coff + 20 + optSize;

const sections = [];
for (let i = 0; i < nsec; i++) {
  const s = secTable + i * 40;
  sections.push({
    name: buf.toString('ascii', s, s + 8).replace(/\0+$/, ''),
    vaddr: u32(s + 12),
    rawptr: u32(s + 20),
    rawsize: u32(s + 16),
  });
}
const text = sections.find((s) => s.name === '.text');
if (!text) fail('no .text section');

// the UTF-16LE "dcomp.dll" literal handed to LoadLibrary
const needle = Buffer.from('dcomp.dll', 'utf16le');
const hit = buf.indexOf(needle);
if (hit < 0) {
  fail('dcomp.dll literal not found: this engine was built without ANGLE DirectComposition');
}
let strRva = -1;
for (const s of sections) {
  if (hit >= s.rawptr && hit < s.rawptr + s.rawsize) strRva = s.vaddr + (hit - s.rawptr);
}
if (strRva < 0) fail('cannot map the dcomp.dll literal into an RVA');
const strPage = strRva & ~0xfff;
const strLow = strRva & 0xfff;

const textDelta = text.rawptr - text.vaddr; // file offset = rva + textDelta
const end = Math.min(text.rawptr + text.rawsize, buf.length) - 8;

const guards = [];
let loads = 0;
for (let off = text.rawptr; off < end; off += 4) {
  const insn = u32(off);
  if (((insn & ADRP_MASK) >>> 0) !== ADRP_VAL) continue;
  const rd = insn & 0x1f;
  let imm = (((insn >>> 5) & 0x7ffff) << 2) | ((insn >>> 29) & 3);
  if (imm & (1 << 20)) imm -= 1 << 21;
  const page = (((off - textDelta) & ~0xfff) + (imm << 12)) >>> 0;
  if (page !== strPage) continue;

  const add = u32(off + 4);
  if (((add & ADD_MASK) >>> 0) !== ADD_VAL) continue;
  if (((add >>> 5) & 0x1f) !== rd) continue;
  if (((add >>> 10) & 0xfff) !== strLow) continue;
  loads++;

  // the guard is the "if (mDirectComposition)" test right before the DComp block:
  //   ldrb w8, [x0, #0x10]   ; the flag
  //   ...
  //   cbz  w8, <skip>
  const g = off - 8;
  if (g < text.rawptr) continue;
  const cbz = u32(g);
  const isGuard = ((cbz & CBZ_MASK) >>> 0) === CBZ_VAL && (cbz & 0x1f) === 8; // cbz w8
  if (!isGuard && cbz !== NOP) continue; // or already a nop from a previous run
  let sawFlagLoad = false;
  for (let p = g - 4; p >= g - 40 && p >= text.rawptr; p -= 4) {
    if (u32(p) === LDRB_W8_M10) { sawFlagLoad = true; break; }
  }
  if (!sawFlagLoad) continue;
  guards.push(g);
}

if (loads === 0) fail('no adrp/add sequence loads dcomp.dll');
if (guards.length !== 1) {
  fail('expected exactly one DirectComposition guard, found ' + guards.length +
       ' (dcomp loads=' + loads + ')');
}

const target = guards[0];
const rva = target - textDelta;
if (u32(target) === NOP) {
  console.log('already patched: ANGLE DirectComposition guard at rva 0x' + rva.toString(16));
} else {
  buf.writeUInt32LE(NOP, target);
  writeFileSync(path, buf);
  console.log('patched: ANGLE DirectComposition guard -> nop (rva 0x' + rva.toString(16) +
              ', file offset 0x' + target.toString(16) + ')');
}
if (readFileSync(path).readUInt32LE(target) !== NOP) fail('verification failed');
