"""Replay of a drive-coprocessor stream (recorded with VICE monitor traces) from the cartridge.

Used for Performers "Next Round", side 1, last part: the 1541 runs its own program and
sends data to the C64 every frame. The C64 receive code is replaced by reads from a
recorded stream in ROM; after NFRAMES frames the part's own end routine is called
(it switches the demo to the next disk side).

Stream format (per frame, in the order the C64 consumes it):
    0, header, values...   data frame (values = what the PHAs in the receive loop pushed)
    1                      "drive not ready" frame (original code path $F767)
    2                      end: restore the loader and jump to the part's end routine
"""
import pickle, re
from asm import assemble

NRP = dict(
    sig_addr=0x71e9, sig=bytes.fromhex('a2048e00dd'),
    rt_off=0x8500,                       # receive code is copied from $71E9 to $F6E9 etc.
    handler=0xf6f3, handler_max=0xf745,  # replaced: BIT $DD00 ... header byte read
    groups=0xfd00,                       # 8 unrolled "LDA $DD00/LSR/LSR/ORA $DD00/PHA"
    after_groups=0xfd50, nodata=0xf767, end=0xfdd7, header_tail=0xf745,
    extra_sites=[0x2dfd],                # setup (copied $2DB2 -> $76B2): BMI <drive missing> -> never taken
    handler_src=0x71f3, groups_src=0x7300,   # where these are at side-change time (copied later)
    gate=dict(side=1, file=20, pattern=bytes.fromhex('200088688501'),   # JSR $8800 in the IRQ (packed literal)
              flag=0x9f39, target=0x8800, ptr=0x0101,    # $9F39 bit 7 clears when file 25 is depacked
              # (the further part starts of side 2 crashed only because the depacker's source
              # pointer $04/$05 was set before long loads, which the demos' IRQs clobber)
              ),
    # side 2 (round2): when the sample of part 83/84 ends ($0101/$0102 = $B5F9) its IRQ calls
    # JSR $4000 = start of part 97, whose IRQ calls $E37F every frame - code from file 100.
    # The cartridge loader (one byte per raster-line window, under this part's IRQ/NMI load
    # ~3.5 KB/s) is slower here than the drive, so file 100 was still loading -> JAM at "Super
    # Jackpot". The start waits until file 100 is loaded and depacked.
    load_gates=[dict(side=1, file=84, pattern=bytes.fromhex('984820004068'), off=2,
                     target=0x4000, need_file=100)],
    trace_pcs=dict(frame=0xf6e9, nodata=0xf767, header=0xf745,
                   push=(0xfd08, 0xfd11, 0xfd1a, 0xfd23, 0xfd2c, 0xfd35, 0xfd3e, 0xfd47)),
)

HID = 0x80          # hidden file numbers HID, HID+1, HID+2 in every side's table


def stream_from_trace(pkl, nframes, cfg=NRP):
    ev = pickle.load(open(pkl, 'rb'))
    tp = cfg['trace_pcs']
    cur = {'type': 0, 'hdr': None, 'vals': []}     # the trace starts inside frame 1
    frames = [cur]
    for e in ev:
        pc, a = e[1], e[2]
        if pc == tp['frame']:
            cur = {'type': 0, 'hdr': None, 'vals': []}; frames.append(cur)
        elif pc == tp['nodata']:
            cur['type'] = 1
        elif pc == tp['header']:
            cur['hdr'] = a
        elif pc in tp['push']:
            cur['vals'].append(a)
    # the first frame of the trace starts after its f6e9 stop: keep it only if complete
    out = bytearray()
    n = 0
    for f in frames:
        if n >= nframes: break
        if f['type'] == 1:
            out.append(1)
        else:
            if f['hdr'] is None: continue
            out.append(0); out.append(f['hdr']); out += bytes(f['vals'])
        n += 1
    out.append(2)
    return bytes(out), n


INST_SRC = r"""
* = $0100
INST:   ldx #4
sg:     lda SIGA,x
        cmp sig,x
        bne quit             ; not the streaming part: do nothing
        dex
        bpl sg
SITES
        lda #HID1            ; (after the sites: one of them is inside the old receive code)
        sta cur
        jsr doload           ; new receive code (at its source address)
        lda #HID2
        sta cur
        jsr doload           ; new receive groups
        lda #0
        sta cur
        lda #RTBANK
        sta $de00
        lda #<RTOFF
        sta rdp+1
        lda #>RTOFF
        sta rdp+2
        ldy $01              ; RD gives $01 back from Y
cl:     jsr RD               ; runtime -> $DF00 tail (RD itself stays intact)
ct:     sta RTORG
        inc rdp+1
        inc ct+1
        lda ct+1
        cmp #<RTEND
        bne cl
quit:   lda #0
        sta cur
        rts
sig:    .byte SIG0,SIG1,SIG2,SIG3,SIG4
"""

RT_SRC = r"""
* = RTORG
; receive groups: X = values in the first chunk, Y = loops (as in the original code)
R:      php                  ; keep the caller's I flag outside the stack area we fill
        pla
        sta rp+1
        sei
        lda $01
        sta r1+1
        lda #$37
        sta $01
        lda #$07
        sta $de02
bk:     lda #STRB
        sta $de00
np:     lda !STRA
        pha
        inc np+1
        bne nw
        jsr WRAP
nw:     dex
        bne np
        dey
        beq dn
        ldx #8
        bne np
dn:     lda #$04
        sta $de02
r1:     lda #$35
        sta $01
rp:     lda #0
        pha
        plp
        ldx #$3c
rj:     jmp AFTER
WRAP:   inc np+2
        lda np+2
        cmp #$c0
        bne w1
        lda #$80
        sta np+2
        inc bk+1
        lda bk+1
        sta $de00
w1:     rts
; one value -> A (Z/N set from it); Y kept, X clobbered
GET1:   sty gy+1
        ldx #<G2
        stx rj+1
        ldx #>G2
        stx rj+2
        ldx #1
        ldy #1
        jmp R
G2:     ldx #<AFTER
        stx rj+1
        ldx #>AFTER
        stx rj+2
gy:     ldy #0
        pla
        rts
; end: copier (in ROM) -> $0100; it puts the loader back into $DF00 and runs the end routine
ENDT:   ldy $01
        lda #$37
        sta $01
        lda #$07
        sta $de02
        lda #CBANK
        sta $de00
        ldx #CLEN
e1:     lda CROM-1,x
        sta !$00ff,x
        dex
        bne e1
        jmp $0100
"""

COPIER_SRC = r"""
* = $0100
        ldx #0
        stx $de00
c1:     lda DF2PAGE*256,x
        sta $df00,x
        inx
        bne c1
        lda #$88             ; side 1 as table page ($80 + 1*8)
        sta SIDEVAR
        lda #$04
        sta $de02
        sty $01
        jmp ENDADDR
"""

HANDLER_SRC = r"""
* = HORG
; $F702 must stay "STA $D012": the part toggles that opcode ($8D/$2C) itself
        jsr GET1
        bne nd
        lda #$40
        sta $f5ef
        nop
        nop
        nop
        lda #$2c
        sta $d012
        lda #$34
        sta $dd02
        lda $065b,y
        sta $fda6
        jsr GET1
        jmp HTAIL
nd:     cmp #1
        bne he
        jmp NODATA
he:     jmp ENDT
"""


def _bytes(out, a, b):
    return bytes(out.get(i, 0) for i in range(a, b))


def build_parts(cfg, syms, rt_bank, rt_off, str_bank, str_off, sites):
    """syms: loader symbols (RD, rdp, cur, side, doload, ...). Returns blobs; 'rt' is a page:
    runtime code (copied to the $DF00 tail) followed at +$C0 by the end copier."""
    cop, cs = assemble(COPIER_SRC, {'SIDEVAR': syms['side'], 'ENDADDR': cfg['end'], 'DF2PAGE': syms.get('DF2PAGE', 0xB0)})
    cimg = _bytes(cop, 0x100, max(cop) + 1)
    varstart = min(syms['side'], syms['cur'], syms['pending'], syms['ent'])
    crom = rt_off + 0xc0
    rsym = {'STRB': str_bank, 'STRA': str_off, 'AFTER': cfg['after_groups'],
            'CLEN': len(cimg), 'CBANK': rt_bank, 'CROM': crom, 'RTORG': 0xdf00}
    out, rs = assemble(RT_SRC, rsym)
    size = max(out) + 1 - 0xdf00
    rtorg = varstart - size
    rsym['RTORG'] = rtorg
    out, rs = assemble(RT_SRC, rsym)
    rtcode = _bytes(out, rtorg, varstart)
    if rtorg < syms['FETCH']:
        raise ValueError('replay: runtime overlaps RD (%04x < %04x)' % (rtorg, syms['FETCH']))
    if len(rtcode) > 0xc0 or len(cimg) > 0x40: raise ValueError('replay: page overflow')
    rt = rtcode + bytes(0xc0 - len(rtcode)) + cimg
    # receive handler and groups (assembled at run-time addresses, stored for source addresses)
    hs, _ = assemble(HANDLER_SRC, {'HORG': cfg['handler'], 'GET1': rs['GET1'], 'ENDT': rs['ENDT'],
                                   'NODATA': cfg['nodata'], 'HTAIL': cfg['header_tail']})
    hb = _bytes(hs, cfg['handler'], max(hs) + 1)
    assert hs.get(0xf702) == 0x8d and hs.get(0xf703) == 0x12, 'replay: $F702 layout'
    if cfg['handler'] + len(hb) > cfg['handler_max']: raise ValueError('replay: handler too long')
    g = bytearray()
    for k in range(8):
        slot = bytes([0xa2, 8 - k, 0x4c, rs['R'] & 255, rs['R'] >> 8]) + b'\xea' * 4
        g += slot
    sites_src = ''.join('        lda #0\n        sta $%04x\n' % s for s in sites) if sites else ''
    isym = {'SIGA': cfg['sig_addr'], 'HID1': HID + 1, 'HID2': HID + 2, 'cur': syms['cur'],
            'doload': syms['doload'], 'RD': syms['RD'], 'rdp': syms['rdp'], 'RTBANK': rt_bank,
            'RTOFF': rt_off, 'RTORG': rtorg, 'RTEND': varstart}
    for i in range(5): isym['SIG%d' % i] = cfg['sig'][i]
    ins, _ = assemble(INST_SRC.replace('SITES', sites_src), isym)
    inst = _bytes(ins, 0x100, max(ins) + 1)
    if 0x100 + len(inst) > 0x1b0: raise ValueError('replay: installer too long')
    return {'inst': inst, 'handler': hb, 'groups': bytes(g), 'rt': rt, 'rtorg': rtorg, 'rtlen': len(rtcode),
            'handler_src': cfg['handler_src'], 'groups_src': cfg['groups_src']}
