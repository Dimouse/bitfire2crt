"""Generic Bitfire -> EasyFlash CRT builder + self-test (profile driven)."""
import sys, os, struct, random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from asm import assemble
import build_crt as B
import re
from ef64 import EF64
from c64 import C64
from bitfire import depack_range
import re as _re
# 1541 VIA accesses ($1800/$1C00/$1C01/$180C) inside demo files = code the demo uploads to the drive itself
DRIVE_IO = _re.compile(rb'[\x8d\xad\x2c\x8e\x8c\xae\xac\x0d\x2d\x4d][\x00\x01\x0c][\x18\x1c]')
DRIVE_WARN = '⚠ демо само загружает свою программу в дисковод (дисковод как сопроцессор/стриминг) — эта часть на картридже, скорее всего, зависнет'

TAB = 0xA000        # 4 sides x $400 : $A000-$AFFF
DFIMG = 0xB000
STUBIMG = 0xBE00
RESET = 0xBF00

STUB_SRC = r"""
* = $0110
stub:   lda #$04
        sta $de02
        jsr $ff84
        jsr $ff87
        jsr $ff8a
        jsr $ff81
        sei
        lda #$00
        sta $de00
        lda #$07
        sta $de02
        ldy #0
pg:     lda ptab,y
        sta cps+2
        tya
        clc
        adc #$80
        sta cp+2
        ldx #0
cp:     lda $8000,x
cps:    sta !$0000,x
        inx
        bne cp
        iny
        cpy #NPAGES
        bne pg
cd:     lda DFIMG,x
        sta $df00,x
        inx
        bne cd
        lda #$04
        sta $de02
        lda #$37
        sta $01
        lda #$08
        sta $ba
        jmp ENTRY
ptab:
"""

RES_SRC = r"""
* = RESORG
SEND:   ldx #0
        stx pending          ; zp flags are scratch: always (re)set them here
PLUGCHK
        cmp #$f0
        bcc sfile
        cmp #$ff
        beq sdone            ; drive reset -> ignore
        and #$0f             ; $f0+n : disk side n, file numbering restarts
sside:  asl a                ; kept as the table page: $80 + side*8
        asl a
        asl a
        ora #$80
ssd:    sta side
        stx cur
        jmp APPLY            ; neutralise busy-waits for a drive that isn't there
sdone:  rts
APPLY:
SITES1
PLUGSIDE
sfile:  cmp #$ef
        beq snext            ; $ef : next file
        cmp #$80
        bcs sdone            ; no such file -> ignore
        sta cur
snext:  lda #1
        sta pending
        rts
POLL:   lda pending
        bne doload
        lda #$c0             ; done: N=1 and C=1 (builds test either)
        sec
        rts
doload: txa
        pha
        tya
        pha
        lda #0
        sta pending
        ldy $01              ; Y = caller's $01 for the whole load
        lda #<NMIT           ; NMI through KERNAL (only inside the ROM window) -> NMIT
        sta $0318
        lda #>NMIT
        sta $0319
        jmp FETCH
resend:
"""

RES2_SRC = r"""
* = RES2ORG
; NMI inside the ROM window ($01=$37): KERNAL does SEI/JMP ($0318) -> here
NMIT:   sty $01              ; demo's memory config back
        stx $de02            ; cartridge off (X=4 in the window) before the demo's
        tsx                  ; return from the NMI to rdx (the window is in page $DF):
        lda #<rdx            ; the byte is read again anyway, and PLP there drops the
        sta $0102,x          ; window's SEI at once - IRQs wait only for the NMI itself
        jmp ($fffa)          ; handler runs: it may INC $01 to $36 = ROMH over $A000
PEND:   pla
        tay
        pla
        tax
        lda #$c0
        sec
        rts
res2end:
"""

DF_SRC = r"""
* = $df00
; Read one ROM byte from (rdp). The cartridge is mapped (16K mode, $01=$37) only for
; the read itself, never while demo code can run.
; Timing: IRQs are masked for ~30 cycles right at the start of a raster line, so a
; raster IRQ (which comes at a line start) is never delayed - even when sprite DMA
; steals cycles at the end of the line. Whether the next line is a badline is decided
; one line ahead, so after the line change only a few cycles pass before the window.
; Interrupts during the wait or inside the window are detected by a stack sentinel
; ($37 where an interrupt would push P - a pushed P never equals $37, its B bit is 0);
; then the byte is read again. An NMI inside the window comes through KERNAL to NMIT,
; which switches the cartridge off and gives the demo its $01 back first.
RD:     .byte $24            ; BIT zp: skips the PLP
rdx:    plp
        php
        tsx
        dex
        dex                  ; sentinel at $00FE+S (S-2)
        stx qs1+1
        stx qs2+1
w1:     lda $d012
c1:     cmp $d012
        beq c1               ; start of line L
        lda $d012
        tax
        sbc $d011            ; C=0 from the CMP above: (L-1-yscroll)&7
        and #$07
        cmp #$06
        beq w1               ; line L+1 is a badline: decide again on the next line
        lda #$37
c2:                          ; the sentinel is re-armed on every pass, so only an
qs1:     sta $0100            ; interrupt right at the start of line L+1 (a raster IRQ
        cpx $d012            ; due there) is caught - frequent sample NMIs earlier in
        beq c2               ; the wait no longer cause endless restarts
qs2:     cmp $0100
        bne rdx
rok:    sei                  ; (an interrupt before this SEI is caught by the sentinel)
        ldx #$04             ; X=4 for the whole window (NMIT relies on it)
        sta $01              ; KERNAL in first, then the cartridge
        lda #$07
        sta $de02
rdp:    lda !$8000
        stx $de02            ; cartridge off, then the demo's $01 back
        sty $01
        plp                  ; (an NMI inside the window restarts at rdx via NMIT)
        rts
FETCH:  lda #1               ; file table lives in bank 1
        sta $de00
        lda cur
        sta rdp+1
        lda side
        sta rdp+2
        lda #<ent
        sta te+1
fl:     jsr RD
te:     sta !ent
        inc rdp+2
        inc te+1             ; ent ends at $DFFF
        bne fl
        lda ent+5
        sta dp+1
        lda ent+6
        sta dp+2
        lda ent+1
        sta rdp+1
        lda ent+2
        sta rdp+2
        lda ent
        sta $de00
cl:     jsr RD
dp:     sta !$1000           ; (not through SRC0: demos use that zero page in IRQs)
        inc rdp+1
        bne s1
        inc rdp+2
        bit rdp+2
        bvc s1
        lda #$80
        sta rdp+2
        inc ent
        lda ent
        sta $de00
s1:     inc dp+1
        bne s2
        inc dp+2
s2:     inc ent+3            ; length stored negated
        bne cl
        inc ent+4
        bne cl
        lda ent+5            ; the load address for the depacker only now: demos'
        sta SRC0             ; IRQs use this zero page while a (long) load runs
        lda ent+6
        sta SRC1
        lda #V318
        sta $0318
        lda #V319
        sta $0319
v318e:  inc cur
        jmp PEND
APPLY2:
SITES2
        rts
GATECODE
cend:
* = $dff6
side:    .byte $80
cur:     .byte 0
pending: .byte 0
ent:     .byte 0,0,0,0,0,0,0
dfend:
"""

HOOK = '        lda #$80\n        sta cur\n        jsr doload\n        jmp $0100\n'
GATE_SRC = '''GATE:   bit $%04x            ; demo race fix: the part may start only when its
        bmi gw               ; file is fully depacked; until then the trigger
        jmp $%04x            ; position of the demo's timeline is held back
gw:     dec $%04x
        rts
GB:     lda #<GC             ; next part's start: point its (packed) trigger call
        sta $%04x            ; at GC
        lda #>GC
        sta $%04x
        jmp $%04x
'''
GC_SRC = '''        rts                  ; APPLY2 (no replay hook on side 2+)
GC:     bit $%04x            ; the next part may start once file 67 is depacked
        %s gw
        jmp $%04x
'''
NMIV = ('        lda #<NMIT           ; NMI through KERNAL (only inside the ROM window) -> NMIT\n'
        '        sta $0318\n        lda #>NMIT\n        sta $0319\n')

def lowstack(DFS, RSS, R2S):
    def r(t, a, b):
        assert t.count(a) == 1, a; return t.replace(a, b)
    RSS = r(RSS, 'doload: txa\n        pha\n        tya\n        pha\n',
            'doload: stx SX               ; X/Y kept in $DF00, not on the stack\n        sty SY\n')
    # one load at a time: while a load runs (e.g. in the main program with IRQs on), a POLL from
    # the demo's IRQ must say "not done yet" - with "done" the IRQ takes the half-loaded file
    # (depacks it / requests the next one) and the depacker runs into garbage
    RSS = r(RSS, 'POLL:   lda pending\n        bne doload\n',
            'POLL:   lda busy\n        bne PBUSY\n        lda pending\n        bne doload\n')
    R2S = r(R2S, 'res2end:', 'PBUSY:  jmp PBDF\nPX:     .byte 0\nbusy:   .byte 0\nbusyS:  .byte 0\nres2end:')
    # ... but a load can also be dropped: the demo's IRQ may throw away the interrupted main
    # program (new stack, next part's code) in the middle of a load. A nested POLL comes from
    # deeper in the stack than the load; one from as high or higher means the loading code is
    # gone - then the file is loaded again from the start (cur is advanced only at the end)
    DFS = r(DFS, 'cend:', 'PBDF:   stx PX\n        tsx\n        cpx busyS\n        ldx PX\n        bcs pbre             ; stack back at/above the load: it was dropped\n'
            '        lda #0               ; N=0, C=0: still loading\n        clc\n        rts\n'
            'pbre:   lda #0\n        sta busy\n        jmp doload\ncend:')
    DFS = r(DFS, 'FETCH:  lda #1 ', 'FETCH:  php                  ; the caller\'s I flag for the end of each ROM window\n'
            '        pla\n        and #4\n        beq cio\n        lda #$78             ; SEI\n'
            '        .byte $2c\ncio:    lda #$58             ; CLI\n        sta ci\n'
            '        dec busy\n        tsx\n        stx busyS\n        lda #1 ')
    pe = 'PEND:   pla\n        tay\n        pla\n        tax\n'
    if pe in DFS: DFS = r(DFS, pe, 'PEND:   inc busy\n        ldy SY\n        ldx SX\n')
    else: R2S = r(R2S, pe, 'PEND:   inc busy\n        ldy SY\n        ldx SX\n')
    DFS = r(DFS, 'RD:     .byte $24            ; BIT zp: skips the PLP\nrdx:    plp\n        php\n', 'RD:\nrdx:\n')
    DFS = r(DFS, '        sty $01\n        plp                  ; (an NMI inside the window restarts at rdx via NMIT)\n',
            '        sty $01\nci:     cli                  ; (SEI if the caller had I=1)\n')
    DFS = r(DFS, 'cend:', 'SX:     .byte 0\nSY:     .byte 0\ncend:')
    return DFS, RSS, R2S

def nmi318(DFS, NB, lo):
    """Censor Designs' build with NMIs (Viva Las Vegas: CIA2 timer NMI once a frame, a raster
    split) - an NMI inside the ROM window ($01=$37) comes through KERNAL: SEI / JMP ($0318), and
    $0318/$0319 are the depacker's code ($20 $E2: JSR $03E2) -> $E220 in KERNAL -> crash.
    Only for the window (SEI, KERNAL in) $0319 = $DF: the vector is $DF00+lo, NMIT sits there
    (lo = the byte at $0318). NMIT returns to RD, whose first byte is the caller's CLI/SEI
    (lowstack has no PLP) - a no-op on a normal call. The sentinel moves from S-2 (pushed P) to
    S (pushed PCH = $DF, never $37) to keep RD's start short enough for NMIT at $DF00+lo."""
    def r(t, a, b):
        assert t.count(a) == 1, a; return t.replace(a, b)
    DFS = r(DFS, 'RD:\nrdx:\n        tsx\n        dex\n        dex                  ; sentinel at $00FE+S (S-2)\n',
            'RD:\nrdx:\nci2:    cli                  ; (SEI if the caller had I=1; an NMI in the window returns here)\n'
            '        tsx                  ; sentinel at $0100+S: an interrupt pushes PCH ($DF) there\n')
    DFS = r(DFS, '        beq w1               ; line L+1 is a badline: decide again on the next line\n        lda #$37\n',
            '        beq w1               ; line L+1 is a badline: decide again on the next line\n'
            'nmib:   bne rk               ; (always)\n* = $df%02x\n' % lo + NB + 'rk:     lda #$37\n')
    DFS = r(DFS, 'rok:    sei                  ; (an interrupt before this SEI is caught by the sentinel)\n',
            'rok:    sei                  ; (an interrupt before this SEI is caught by the sentinel)\n'
            '        ldx #$df             ; NMI with KERNAL in: JMP ($0318) -> $DF%02X = NMIT\n'
            '        stx $0319\n' % lo)
    DFS = r(DFS, '        sty $01\nci:     cli', '        sty $01\n        ldx #V319            ; the depacker\'s code byte back\n'
            '        stx $0319\nci:     cli')
    DFS = r(DFS, '        pla\n        and #4\n        beq cio\n        lda #$78             ; SEI\n'
            '        .byte $2c\ncio:    lda #$58             ; CLI\n        sta ci\n',
            '        pla\n        and #4               ; I -> $20: CLI ($58) or SEI ($78)\n        asl a\n        asl a\n'
            '        asl a\n        ora #$58\n        sta ci\n        sta ci2\n')
    DFS = r(DFS, '        lda #$80\n        sta rdp+2\n', '        asl rdp+2            ; $C0 -> $80\n')
    return DFS

def nmi318_space(DFS, RSS, R2S):
    """Room for nmi318 in the $DF00 page: PBDF goes to the resident right before doload (falls
    into it, PBUSY is gone), SX/SY to RES2; RES: LSR pending, no JMP APPLY when APPLY is RTS."""
    def r(t, a, b):
        assert t.count(a) == 1, a; return t.replace(a, b)
    pb = ('PBDF:   stx PX\n        tsx\n        cpx busyS\n        ldx PX\n        bcs pbre             ; stack back at/above the load: it was dropped\n'
          '        lda #0               ; N=0, C=0: still loading\n        clc\n        rts\n'
          'pbre:   lda #0\n        sta busy\n        jmp doload\n')
    DFS = r(DFS, pb, '')
    DFS = r(DFS, 'SX:     .byte 0\nSY:     .byte 0\n', '')
    R2S = r(R2S, 'PBUSY:  jmp PBDF\n', 'SX:     .byte 0\nSY:     .byte 0\n')
    RSS = r(RSS, '        bne PBUSY\n', '        bne PBDF\n')
    RSS = r(RSS, 'doload: stx SX               ; X/Y kept in $DF00, not on the stack\n        sty SY\n        lda #0\n        sta pending\n',
            'PBDF:   stx PX               ; POLL during a load (lowstack)\n        tsx\n        cpx busyS\n        ldx PX\n'
            '        lda #0               ; N=0, C=0: still loading\n        bcs pbre             ; stack back at/above the load: it was dropped\n'
            '        clc\n        rts\npbre:   sta busy             ; -> load it again\n'
            'doload: stx SX               ; X/Y kept in RES2, not on the stack\n        sty SY\n        lsr pending          ; 1 -> 0\n')
    ja = "        jmp APPLY            ; neutralise busy-waits for a drive that isn't there\nsdone:  rts\nAPPLY:\n        rts\n"
    if ja in RSS: RSS = RSS.replace(ja, 'sdone:\nAPPLY:\n        rts\n')
    return DFS, RSS, R2S

def vectors_are_code(img, ro):
    """Censor Designs' Bitfire keeps code on the KERNAL vectors ($0314-$0333): something in
    the resident branches or jumps there. Then $0318 must never be changed (a load in the IRQ
    while the depacker runs would hit it), and such demos use no NMI."""
    for q in range(0x200, 0x3fe):
        b = img[ro + q]
        if b in (0x10, 0x30, 0x50, 0x70, 0x90, 0xb0, 0xd0, 0xf0):
            t = q + 2 + (img[ro + q + 1] ^ 0x80) - 0x80
        elif b in (0x20, 0x4c) and q < 0x3fd:
            t = img[ro + q + 1] | img[ro + q + 2] << 8
        else: continue
        if 0x314 <= t < 0x334: return True
    return False

V318 = '        lda #V318\n        sta $0318\n        lda #V319\n        sta $0319\n'
# load gate: the part start (JSR/JMP target from the demo's timeline, usually in an IRQ) is let
# through only when the loader has passed file `need` (cur > need) and the depacker has written
# the file's last changed byte (marker). Otherwise RTS: the trigger fires again next time.
LG_SRC = '''LG%d:    lda cur              ; load gate: part $%04x needs file %d of this side
        cmp #%d
        bcc %s
        lda $%04x            ; last byte the depacker writes: $%02x when done
%s        bne %s
        jmp $%04x
'''

def depack_marker(res, la, data, prof):
    """Last address in the packed area whose depacked value differs from the packed byte."""
    m = C64(); m.p01 = 0x34; m.ram[0x200:0x400] = res
    m.ram[la:la + len(data)] = data
    m.ram[prof['src']] = la & 255; m.ram[prof['src'] + 1] = la >> 8
    cp = m.cpu; cp.s = 0xf0; cp.push(0xff); cp.push(0xf7); cp.pc = prof['decomp']; cp.i = 1
    if m.run(stop=lambda mm: mm.cpu.pc == 0xfff8, maxsteps=8_000_000)[0] != 'stop':
        raise ValueError('load gate: файл не распаковывается')
    d = [x for x in range(la, la + len(data)) if m.ram[x] != data[x - la]]
    if not d: raise ValueError('load gate: нет байта-признака конца распаковки')
    return d[-1], m.ram[d[-1]]

def _lgates(logic, d2):
    lgs = (logic or {}).get('load_gates') or []
    if not lgs: return ''
    rts_ok = re.search(r'APPLY2:\s*\n\s+rts\s*\n', d2) is not None
    w = 'APPLY2' if rts_ok else 'lgw'
    out = ''
    for i, g in enumerate(lgs):
        addr, val = g['_marker']
        out += LG_SRC % (i, g['target'], g['need_file'], g['need_file'] + 1, w, addr, val,
                         ('        cmp #$%02x\n' % val) if val else '', w, g['target'])
    if not rts_ok: out += 'lgw:    rts\n'
    return out

def _d2src(DFS, logic):
    """$DF00 for sides 2+ (installed by the replay end copier): no replay hook, gates instead."""
    d2 = DFS.replace(HOOK, _gc(logic) if (logic.get('gate') or {}).get('chain') else '')
    return d2.replace('gatepos:', _gate(logic) + _lgates(logic, d2) + 'gatepos:')

def sources(prof, logic, k=0):
    return [x.replace('GATECODE', 'gatepos:') if i == 0 else x for i, x in enumerate(_sources(prof, logic, k))]

def _gate(logic):
    g = (logic or {}).get('gate')
    if not g: return ''
    if not g.get('chain'):
        return GATE_SRC.split('GB:')[0] % (g['flag'], g['target'], g['ptr'])
    c = g['chain']
    return GATE_SRC % (g['flag'], g['target'], g['ptr'], c['patch'], c['patch'] + 1, c['target'])

def _gc(logic):
    c = logic['gate']['chain']
    return GC_SRC % (c['flag'], c['branch'], c['next'])

def _sources(prof, logic, k=0):
    """k = how many busy-wait sites are checked in the resident part (rest go to $DF00)."""
    plug = logic.get('plug') if logic else None
    sites = list(logic.get('sites', [])) if logic else []
    rs = RES_SRC.replace('PLUGCHK', ('        cmp #$%02x\n        beq snxs' % plug) if plug is not None else '')
    rs = rs.replace('PLUGSIDE', ('snxs:   lda side             ; drive plugin = "wait for next disk"\n'
                                 '        adc #7               ; C=1 here -> side+1 (+8 pages)\n        bne ssd') if plug is not None else '')
    groups = [list(g) for g in (logic.get('groups') or [[x] for x in sites])] if sites else []
    def code(grps, tag):
        # site = address of the branch offset byte ($FB) of BIT/LDA $DD00 ; BMI/BVS *-3.
        # Sites from one file are in memory together: check the first, patch them all.
        out = ''
        for i, g in enumerate(grps):
            out += '        cpx $%04x\n        bne %s%d\n' % (g[0], tag, i)
            out += ''.join('        sta $%04x\n' % a for a in g)
            out += '%s%d:\n' % (tag, i)
        return out
    if logic and logic.get('replay'):
        # side change: load hidden file $80 to $0100 and run it (installs the stream replay
        # if the streaming part is in memory; it also neutralises the busy-wait sites)
        rs = rs.replace('SITES1', '        jmp APPLY2\n')
        df = DF_SRC.replace('SITES2', HOOK)          # $0100 puts cur back to 0
        return df, rs, RES2_SRC
    if sites:
        s1 = '        ldx #$fb\n        lda #0\n' + code(groups[:k], 'na') + '        jmp APPLY2\n'
    else:
        s1 = '        rts\n'
    rs = rs.replace('SITES1', s1)
    df = DF_SRC.replace('SITES2', code(groups[k:], 'nb'))
    return df, rs, RES2_SRC

def build(out_fn, a, files_by_side, name, logic=None):
    """a: analyse_bitfire() result; files_by_side: [(sid, [(addr, data)])] in side order"""
    prof = a['prof']
    img = bytearray(a['snap'])
    def put(x, bs):
        for i, b in enumerate(bs): img[x + i] = b
    J = lambda t: [0x4c, t & 255, t >> 8]
    put(a['p_detect'], J(a['p_after_detect']))
    put(a['p_wait'], J(a['copyloop']))
    put(a['p_end'] + 9, [0x00])
    put(a['p_ntsc'], J(a['p_end']))
    nsites = len(logic.get('groups') or logic.get('sites') or []) if logic and not logic.get('replay') else 0
    res0 = bytes(a['snap'][a['res_off'] + 0x200:a['res_off'] + 0x400])     # original resident
    for lg in (logic or {}).get('load_gates') or []:
        if lg.get('need_file') is None: continue
        la, data = files_by_side[lg['side']][1][lg['need_file']]
        lg['_marker'] = lg.get('marker') or depack_marker(res0, la, data, prof)
    ok = None
    NB = RES2_SRC[RES2_SRC.index('NMIT:'):RES2_SRC.index('PEND:')]
    PB = RES2_SRC[RES2_SRC.index('PEND:'):RES2_SRC.index('res2end:')]
    # Censor Designs' build (decomp LDA #$92): loads in the IRQ while the main depacks, and the
    # depacker's code covers $0318 - so the NMI vector must stay untouched (their demos use no NMI)
    no318 = img[a['res_off'] + prof['decomp'] + 1] == 0x92 and vectors_are_code(img, a['res_off'])
    if logic is not None: logic['no318'] = no318
    # Censor build: first with NMIT for NMIs in the ROM window (nmi318), then without (old way)
    tries = [(n, k, d) for n in ((True, False) if no318 else (False,)) for k in range(0, nsites + 1)
             for d in ((0, 2, 1) if (logic or {}).get('replay') else (0, 1, 2))]
    for nmi_ok, k, ndf in tries:
        DFS, RSS, R2S = sources(prof, logic, k)
        if no318:                # resident code sits on $0314-$0333: leave the NMI vector alone
            RSS = RSS.replace(NMIV, ''); DFS = DFS.replace(V318, ''); R2S = R2S.replace(NB, '')
        if ndf:                  # no room in RES2: NMIT or PEND goes to the $DF00 page
            BLK = NB if ndf == 1 else PB
            if "cend:" not in DFS or BLK not in R2S: continue
            R2S = R2S.replace(BLK, '')
            if ndf == 2: DFS = DFS.replace('        jmp PEND\n', BLK, 1)   # falls into it: no JMP
            else: DFS = DFS.replace('cend:', BLK + 'cend:', 1)
        if no318:                # and the demo keeps code low in the stack page: use no
            DFS, RSS, R2S = lowstack(DFS, RSS, R2S)   # more stack than the original loader
            if nmi_ok:           # NMI in the ROM window -> NMIT at $DF00 + ($0318)
                DFS = nmi318(DFS, NB, img[a['res_off'] + 0x318])
                DFS, RSS, R2S = nmi318_space(DFS, RSS, R2S)
        zv = prof['hdr']
        syms = {'TAB': TAB, 'SRC0': prof['src'], 'SRC1': prof['src'] + 1,
                'RESORG': prof['free'][0], 'RES2ORG': prof['free2'][0]}
        allsyms = dict(syms)
        allsyms['V318'] = img[a['res_off'] + 0x318]; allsyms['V319'] = img[a['res_off'] + 0x319]
        for kk in ('NMIT', 'FETCH', 'APPLY', 'APPLY2', 'SEND', 'POLL', 'PEND', 'side', 'cur', 'pending', 'nmif', 'doload', 'PBDF', 'PX', 'busy', 'busyS', 'SX', 'SY'):
            allsyms[kk] = 0xdfff
        allsyms['PBUSY'] = prof['free2'][0]   # (branch target near POLL)
        for _ in range(3):
            df, dsyms = assemble(DFS, allsyms); allsyms.update(dsyms)
            rs, rsy = assemble(RSS, allsyms); allsyms.update(rsy)
            r2, r2y = assemble(R2S, allsyms); allsyms.update(r2y)
        fit2 = True
        if (logic or {}).get('gate') or (logic or {}).get('load_gates'):   # the side-2 copy must fit too
            d2 = _d2src(DFS, logic); s2 = dict(allsyms)
            for _ in range(3):
                _o2, y2 = assemble(d2, s2); s2.update(y2)
            fit2 = y2['cend'] <= 0xdff6
        if os.environ.get('FITDBG'): print('FIT', k, ndf, hex(dsyms['cend']), hex(rsy['resend']), hex(prof['free'][1]), hex(r2y['res2end']), hex(prof['free2'][1]))
        if nmi_ok and dsyms['nmib'] + 2 > dsyms['NMIT']: continue   # RD's start runs into NMIT
        if fit2 and dsyms['cend'] <= 0xdff6 and rsy['resend'] <= prof['free'][1] and r2y['res2end'] <= prof['free2'][1]:
            ok = k; break
    if logic is not None: logic['nmi318'] = bool(no318 and nmi_ok and ok is not None)
    if ok is None:
        raise ValueError('код загрузчика не помещается (ожиданий дисковода для патча: %d)' % nsites)
    g = (logic or {}).get('gate')
    lgs = (logic or {}).get('load_gates') or []
    if g or lgs:                            # point the demo's part-start calls at the gates
        # $DF00 for sides 2+: no replay hook, the gates in its place (same layout before)
        d2 = _d2src(DFS, logic)
        s2 = dict(allsyms)
        for _ in range(3):
            df2, y2 = assemble(d2, s2); s2.update(y2)
        if y2['cend'] > 0xdff6: raise ValueError('gate: код для стороны 2 не помещается')
        for k2 in ('FETCH', 'APPLY2', 'side', 'cur', 'pending', 'ent', 'rdx', 'RD', 'PEND', 'v318e'):
            if y2[k2] != allsyms[k2]: raise ValueError('gate: сдвиг ' + k2)
        for k2 in ['GATE', 'GB'] + ['LG%d' % i for i in range(len(lgs))]:
            if k2 in y2: allsyms[k2] = y2[k2]
        logic['_df2'] = bytes(df2.get(0xdf00 + i, 0) for i in range(256))
        allsyms['DF2PAGE'] = 0xB1
        for i, lg in enumerate(lgs):        # load gates: JSR/JMP <part> -> JSR/JMP LGi
            sl = files_by_side[lg['side']][1]; la, data = sl[lg['file']]
            p = data.find(lg['pattern'])
            if p < 0 or data.find(lg['pattern'], p + 1) >= 0:
                raise ValueError('load gate: образец %s не найден' % lg['pattern'].hex())
            q = p + lg.get('off', 0); ga = allsyms['LG%d' % i]
            if data[q] not in (0x20, 0x4c) or data[q + 1] | data[q + 2] << 8 != lg['target']:
                raise ValueError('load gate: по смещению нет JSR/JMP $%04x' % lg['target'])
            data = bytearray(data); data[q + 1] = ga & 255; data[q + 2] = ga >> 8
            sl[lg['file']] = (la, bytes(data))
    if g:
        sl = files_by_side[g['side']][1]; la, data = sl[g['file']]
        p = data.find(g['pattern'])
        if p < 0 or data.find(g['pattern'], p + 1) >= 0: raise ValueError('gate: образец не найден')
        ga = allsyms['GATE']; data = bytearray(data); data[p + 1] = ga & 255; data[p + 2] = ga >> 8
        sl[g['file']] = (la, bytes(data))
        if g.get('chain'):
            c = g['chain']                      # next part start (side 2): its trigger -> GB
            sl = files_by_side[g['side']][1]; la, data = sl[c['file']]
            p = data.find(c['pattern'])
            if p < 0 or data.find(c['pattern'], p + 1) >= 0: raise ValueError('gate: образец %s не найден' % c['pattern'].hex())
            data = bytearray(data); data[p + 1] = allsyms['GB'] & 255; data[p + 2] = allsyms['GB'] >> 8
            sl[c['file']] = (la, bytes(data))
    R = lambda x: x + a['res_off']
    put(R(prof['send']), J(rsy['SEND'])); put(R(prof['poll']), J(rsy['POLL']))
    if prof['bvc']: put(R(prof['bvc']), [0x00])
    for x in range(prof['free'][0], rsy['resend']): img[R(x)] = rs[x]
    for x in range(prof['free2'][0], r2y['res2end']): img[R(x)] = r2[x]
    pages = a['pages']
    stub, ssyms = assemble(STUB_SRC, {'DFIMG': DFIMG, 'NPAGES': len(pages), 'ENTRY': a['entry']})
    stub_bytes = bytes(stub[x] for x in range(0x110, ssyms['ptab'])) + bytes(pages)
    rst, _ = assemble(B.RESET_SRC, {'STUBV': STUBIMG - 0xA000 + 0xE000, 'STUBLEN': len(stub_bytes)})
    rom = bytearray(b'\xff' * (64 * 16384))
    def romput(bank, addr, bs):
        o = bank * 16384 + (addr - 0x8000); rom[o:o + len(bs)] = bs
    romput(0, 0x8000, b''.join(bytes(img[p*256:p*256+256]) for p in pages))
    romput(0, DFIMG, bytes(df.get(0xdf00 + i, 0) for i in range(256)))
    romput(0, STUBIMG, stub_bytes)
    romput(0, RESET, bytes(rst.get(0xff00 + i, 0xff) for i in range(256)))
    if logic and logic.get('_df2'): romput(0, 0xB100, logic['_df2'])   # $DF00 for sides 2+
    pos = 2 * 16384; tables = bytearray(0x2000)
    if len(files_by_side) > 4: raise ValueError('больше 4 сторон')
    for si, (sid, files) in enumerate(files_by_side):
        if (sid & 0x0f) != si: raise ValueError('стороны не по порядку ($F0, $F1, ...)')
        if len(files) > 128: raise ValueError('больше 128 файлов на стороне')
        for i, (la, data) in enumerate(files):
            n = len(data); bank = pos // 16384; off = 0x8000 + pos % 16384
            if pos + n > len(rom): raise ValueError('не помещается в 1 МБ EasyFlash')
            rom[pos:pos + n] = data
            neg = (0x10000 - n) & 0xffff
            for f, v in enumerate([bank, off & 255, off >> 8, neg & 255, neg >> 8, la & 255, la >> 8]):
                tables[(si * 8 + f) * 256 + i] = v
            pos += n
    if logic and logic.get('replay'):
        import replay as RP
        rp = logic['replay']; cfg = rp.get('cfg', RP.NRP)
        stream, nfr = RP.stream_from_trace(rp['trace'], rp['frames'], cfg)
        pos = (pos + 255) & ~255
        rt_pos = pos; pos += 256
        str_pos = pos; pos += len(stream)
        if pos > len(rom): raise ValueError('запись потока не помещается в 1 МБ')
        rom[str_pos:str_pos + len(stream)] = stream
        bo = lambda p: (p // 16384, 0x8000 + p % 16384)
        parts = RP.build_parts(cfg, allsyms, *bo(rt_pos), *bo(str_pos),
                               list(logic.get('sites', [])) + cfg['extra_sites'])
        rom[rt_pos:rt_pos + len(parts['rt'])] = parts['rt']
        for j, (la, data) in enumerate(((0x100, parts['inst']), (parts['handler_src'], parts['handler']),
                                        (parts['groups_src'], parts['groups']))):
            n = len(data); bank, off = bo(pos)
            rom[pos:pos + n] = data
            neg = (0x10000 - n) & 0xffff
            for si in range(len(files_by_side)):
                for f, v in enumerate([bank, off & 255, off >> 8, neg & 255, neg >> 8, la & 255, la >> 8]):
                    tables[(si * 8 + f) * 256 + RP.HID + j] = v
            pos += n
        logic['replay_info'] = {'frames': nfr, 'bytes': len(stream), 'rtorg': parts['rtorg']}
    romput(1, 0x8000, tables)
    nbanks = (pos + 16383) // 16384
    hdr = bytearray(64)
    hdr[0:16] = b'C64 CARTRIDGE   '; hdr[16:20] = struct.pack('>I', 64)
    hdr[20:22] = struct.pack('>H', 0x0100); hdr[22:24] = struct.pack('>H', 32)
    hdr[24] = 1; hdr[25] = 0
    nm = name.encode('ascii', 'replace')[:31]; hdr[32:32 + len(nm)] = nm
    out = bytearray(hdr)
    for b in range(nbanks):
        for chip, la in ((0, 0x8000), (1, 0xA000)):
            o = b * 16384 + chip * 8192; chunk = rom[o:o + 8192]
            if b > 0 and chunk == b'\xff' * 8192: continue
            out += b'CHIP' + struct.pack('>IHHHH', 0x2010, 2, b, la, 0x2000) + chunk
    open(out_fn, 'wb').write(out)
    return rom, pos

def verify(rom, a, boot, files_by_side, log=print, seed=1, prob=0.002, logic=None):
    drivecode = []
    """Boot the cart; then for every file in demo order: raw load must give exactly the
    disk data; packed files are also loaded+depacked on the fly and compared to the
    original resident. Random NMI/IRQ are injected inside the loader."""
    prof = a['prof']
    random.seed(seed)
    res_orig = bytes(boot.boot_ram[0x200:0x400])
    m = EF64(rom)
    def rts(mm):
        cp = mm.cpu; cp.pc = ((cp.pull() | cp.pull() << 8) + 1) & 0xffff
    for x in (0xff84, 0xff87, 0xff8a, 0xff81): m.traps[x] = rts
    m.cpu.pc = 0xff00
    first_pc = boot.final_pc
    r = m.run(stop=lambda mm: mm.cpu.pc == first_pc, maxsteps=60_000_000)
    if r[0] != 'stop': return False, 'картридж не дошёл до старта демки ($%04X)' % first_pc
    m.dev_on = False      # loader tests below call the resident directly
    ref = boot.boot_ram; snap = a['snap']
    bad = [x for x in range(0x0400, 0x10000) if ref[x] != snap[x] and m.ram[x] != ref[x]
           and not 0xd000 <= x < 0xe000 and (x >> 8) not in a['pages']]
    if bad: return False, 'после старта с картриджа память отличается (%d байт, с $%04X)' % (len(bad), bad[0])
    hz = prof['hdr']
    H1 = bytes([0xc6, hz, 0xee, 0x40, 0x01, 0x40]); H2 = bytes([0xe6, hz + 2, 0xee, 0x41, 0x01, 0x40])
    active = [False]; stats = {'nmi_win': 0, 'bad_irq': 0, 'cart_on': 0}
    lo_r, hi_r = prof['free']
    def hook(mm):
        cp = mm.cpu
        if not active[0]: return
        if cp.pc in (0x120, 0x128) and mm.mode() != 'off': stats['cart_on'] += 1
        if mm.ram[0xfffa:0xfffc] != b'\x20\x01' or mm.ram[0xfffe:0x10000] != b'\x28\x01': return
        if mm.ram[0x120:0x126] != H1 or mm.ram[0x128:0x12e] != H2: return
        if not (0xdf00 <= cp.pc < 0xe000 or 0x200 <= cp.pc < 0x400): return
        if nm[0] <= cp.pc < nm[0] + 11: return   # NMIs don't come back-to-back in reality
        if (not (logic or {}).get('no318') or (logic or {}).get('nmi318')) and random.random() < prob:
            if mm.p01 == 0x37: stats['nmi_win'] += 1
            cp.irq(0xfffa)
        elif cp.i == 0 and random.random() < prob:
            if mm.p01 & 2: stats['bad_irq'] += 1
            cp.irq(0xfffe)
    m.nmi_hook = hook
    nm = [-100]
    def call(pc, av=0, p01=0x35):
        if nm[0] < 0:
            pat = bytes([0x84, 0x01, 0x8e, 0x02, 0xde, 0xba, 0xa9])
            for q in list(range(0xdf00, 0xdff9)) + list(range(0x200, 0x3f9)):
                if bytes(m.read(q + i) for i in range(7)) == pat: nm[0] = q; break
        cp = m.cpu; cp.s = 0xf0; cp.push(0xff); cp.push(0xf7); cp.pc = pc; cp.a = av; cp.i = 0
        m.p01 = p01
        return m.run(stop=lambda mm: mm.cpu.pc == 0xfff8, maxsteps=60_000_000)
    def prep():
        for z in range(prof['hdr'], prof['hdr'] + 5):     # demos may reuse these between loads
            m.ram[z] = random.randrange(256)
        m.ram[0xfffa:0xfffc] = b'\x20\x01'; m.ram[0xfffe:0x10000] = b'\x28\x01'
        m.ram[0x120:0x126] = H1; m.ram[0x128:0x12e] = H2
    def cmp(exp):
        return [q for q in range(0x200, 0x10000) if exp[q] != m.ram[q]
                and not prof['hdr'] <= q < prof['hdr'] + 5
                and not 0xd000 <= q < 0xe000 and not 0x100 <= q < 0x200 and not 0x200 <= q < 0x400]
    nraw = ncomp = 0
    for si, (sid, files) in enumerate(files_by_side):
        if si > 0:
            cmd = (logic or {}).get('trans', {}).get(si) or sid
            prep()
            rpa = (logic or {}).get('replay') and __import__('replay').NRP['sig_addr']
            if rpa: m.ram[rpa] ^= 0xff          # the stream replay must not install here
            call(prof['raw'] + 2, cmd)          # like the demo: JSR send + wait
            if rpa: m.ram[rpa] ^= 0xff
            for st in ([] if (logic or {}).get('replay') else (logic or {}).get('sites', [])):
                if m.ram[st-1] == 0x30 and m.ram[st] == 0xfb:
                    return False, 'ожидание дисковода на $%04X не обезврежено' % st
        for i, (la, data) in enumerate(files):
            if si == 0 and i == 0: continue
            # 1) raw load by number: memory must equal before + file
            prep(); before = bytearray(m.ram); active[0] = True
            call(prof['send'], i); call(prof['raw_loop'])
            active[0] = False
            exp = bytearray(before); exp[la:la+len(data)] = data
            d = cmp(exp)
            if d: return False, 'файл %d стороны $%02X (raw): %d байт отличается' % (i, sid, len(d))
            if m.ram[prof['src']] | m.ram[prof['src']+1] << 8 != la:
                return False, 'файл %d стороны $%02X: неверный указатель распаковщика' % (i, sid)
            nraw += 1
            # 2) packed: reload with load_comp and compare to original depacker
            rg = depack_range(res_orig, la, data, prof)
            if rg is None or (rg[0] <= 0xdfff and rg[1] >= 0xd000): continue
            if rg[1] - rg[0] + 1 < len(data): continue   # not a packed file (raw data the demo never depacks)
            if 0xd0 <= data[1] <= 0xdf: continue          # depacks under I/O (the demo does that with $01=$34)
            m.ram[:] = before; prep()
            call(prof['send'], i)             # re-select file i, then load_comp of "next" = i
            prep()
            x = C64(); x.p01 = 0x35; x.ram[:] = before; x.ram[0x200:0x400] = res_orig
            x.ram[la:la+len(data)] = data; x.ram[prof['src']] = la & 255; x.ram[prof['src']+1] = la >> 8
            cp = x.cpu; cp.s = 0xf0; cp.push(0xff); cp.push(0xf7); cp.pc = prof['decomp']; cp.i = 1
            x.run(stop=lambda mm: mm.cpu.pc == 0xfff8, maxsteps=60_000_000)
            active[0] = True
            try: call(prof['comp'])
            except RuntimeError as ex: return False, 'файл %d стороны $%02X (распаковка): %s' % (i, sid, ex)
            active[0] = False
            d = cmp(x.ram)
            if d: return False, 'файл %d стороны $%02X (распаковка): %d байт отличается' % (i, sid, len(d))
            ncomp += 1
            seg = bytes(x.ram[rg[0]:rg[1] + 1])
            if len(DRIVE_IO.findall(seg)) >= 12: drivecode.append('$%02X/%d' % (sid, i))
    if stats['bad_irq']: return False, 'IRQ при включённом KERNAL'
    if stats['cart_on']: return False, 'обработчик прерывания демки запущен при включённом картридже (%d раз)' % stats['cart_on']
    msg = '%d загрузок, из них %d с распаковкой; NMI внутри окна ROM: %d' % (nraw, ncomp, stats['nmi_win'])
    if drivecode:
        msg += '; ' + DRIVE_WARN + ' (файлы ' + ', '.join(drivecode[:6]) + ')'
    return True, msg
