"""Fast sequential EasyFlash loader for Bitfire conversions (Next Round).

Why: the byte-per-window loader of conv.py needs ~3 raster lines per byte; Next Round's timeline
(parts start when a load is done) then runs behind the disk version by up to 11 s and the music
of side 1 goes out of sync.

How:
- The cartridge stays in 16K mode ($DE02=7) for the whole load. The demo loads with $01=$35/$25
  (HIRAM=0): then neither ROML nor ROMH is visible (CPU or VIC). Only the resident NMI handler
  sets HIRAM ($0201: INC $01 -> music at $0803); VICE audit: the music never reads $A000-$BFFF.
- A window (SEI, $01=$37) right after the start of a raster line (not a badline) reads 2 bytes
  (16 cycles, CLI <= cycle ~53): it ends before the next line even with sprite DMA. 4-byte windows
  ran into the next line and delayed raster IRQs; Next Round's jitter-corrected IRQ handlers (CIA
  timer -> computed branch into a NOP slide, e.g. $EC89 on side 1) then jumped into garbage and
  clobbered X/Y of the loader. Stack sentinel as in conv.RD, re-armed on every pass of the wait
  (armed once per line it was hit by side 2's sample NMIs nearly always).
- Side 1 image: the window goes to the line after the decision. Sides 2+ image (Next Round side 2:
  CIA2 NMIs every 126 cycles = every 2nd line, handler from cycle ~10 to ~50): decided one line
  earlier - on a free line, wait out the NMI line, window on the next free line; after any
  interrupt hit (sentinel or NMI inside the window) the target parity flips (par). Both images
  have the same layout (the variants differ in operands only).
- An NMI inside the window comes through KERNAL ($FE43 -> JMP ($0318)) to NMIT, which gives the
  demo its $01 back and makes the NMI return to rsp1 (restart of the window).
- The demo only ever loads "the next file" ($EF; side changes $ED/$Fx), so all files are one
  stream in ROM, in load order, from bank 1 on; the position (bank, page, index) stays in the
  loader between loads. No file table.

Stream: a file is a chain of segments; every segment is [header][groups], 4-byte groups,
4-aligned (so a group never crosses a ROM page).
    header = [ptr lo, ptr hi, -groups (1 byte), flag]   flag 0: last segment of the file
    ptr = target - index of the segment's first group (16 bit); the groups are stored by
    STA (P),Y with the same Y that reads them, so page crossings of ROM and RAM go together.
A header is read into ent ($DFFC) and copied to P..P+3 (it cannot be stored through (P) itself:
the first byte would change the pointer the other three bytes are stored with).
Chain of a file: main segments (<= 256 groups each), tail group (the last 4 bytes again, when the
length is not a multiple of 4), and last a group [la lo, la hi, 0, 0] to ent (for the depacker).
"""
import os, sys, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from asm import assemble

STREAM0 = 1 * 16384           # stream starts at bank 1 ($8000)
ENT = 0xDFFC
VARS = dict(side=0xDFF6, cur=0xDFF7, pending=0xDFF8, par=0xDFF9, ent=ENT)
CODE_END = 0xDFF6             # $DF00 code must end before the variables

FDF_SRC = r"""
* = $df00
; ---- read a chain of segments; Y = index of its first header in the current ROM page
SEG:    tya                  ; P = ent - Y: the header group lands in ent..ent+3
        eor #<ent            ; (ent = $DFFC, Y 4-aligned: $FC - Y = $FC xor Y)
        sta P
        lda #>ent
        sta P+1
        lda #$ff
        sta P+2              ; one group
        sta P+3              ; $FF: header phase
LOOP:   tsx                  ; S is the same for the whole segment
        stx qs1+1            ; sentinel where an interrupt pushes PCH ($DF, never $37)
        stx qs0+1
        stx qs2+1
rsp1:                        ; NMI inside a window (NMIT returns here): stack back,
rsp:    ldx qs1+1            ; the bytes the window pushed are dropped
        txs
ic2:    cli                  ; (NMI frame had I=1) CLI or SEI as the loader was called
flip:   inc par              ; after an interrupt: target lines of the other parity
again:  lda $d012
        tax                  ; X = line L
        sec
        sbc $d011
        and #$07
        cmp #BADL            ; side 1: #7 (L+1 badline); sides 2+: #6 (L+2 badline)
        beq again
PARV
        lda #$37             ; sentinel and the $01 of the window
QV
qs1:    sta $0100            ; re-armed on every pass: only an interrupt right at the
        cpx $d012            ; start of the window line counts
        beq qs1
        ldx $01              ; X = demo's $01 (NMIT relies on it)
qs2:    cmp $0100            ; before SEI, as conv.RD: an interrupt that returns between the
        bne flip             ; line read and the re-arm makes the window late (rare)
        sei                  ; window: 17..37 cycles into the line (+ sprite DMA), CLI <= 53:
        sta $01              ; a raster IRQ of the next line is not delayed
s1:     lda PAGE0*256+1,y
        pha
s0:     lda PAGE0*256,y
        stx $01
icl:    cli                  ; SEI instead when the loader was called with I=1
        sta (P),y            ; stored with the demo's $01
        iny
        pla
        sta (P),y
        iny
        tya
        beq wrap             ; (Y = 0: a group is complete too)
        and #3
        bne again            ; the group is not complete yet
cnt:    inc P+2
        bne again
        lda P+3
        bmi hdr              ; a header has arrived in ent
        lsr a                ; C = flag: 1 = the next header follows (FETCH calls SEG again)
        rts
hdr:    ldx #3
h1:     lda ent,x
        sta P,x
        dex
        bpl h1
        bmi again
wrap:   inc P+1
        ldx s0+2
        inx
        cpx #$c0
        bcc w1
        inc bk+1             ; past ROMH: next bank, ROML
        lda bk+1
        sta $de00
        ldx #$80
w1:     stx s0+2
        stx s1+2
        bne cnt
; ---- load the next file of the stream
FETCH:  php
        pla
        and #$04             ; I flag -> CLI ($58) or SEI ($78) after the windows
        asl a
        asl a
        asl a
        ora #$58
        sta icl
        sta ic2
        lda #$07
        sta $de02            ; 16K mode for the whole load (invisible with HIRAM=0)
bk:     lda #BANK0
        sta $de00
yp:     ldy #Y0
fs:     jsr SEG
        bcs fs
        sty yp+1
        inc cur
        jmp FEND
GATEPRE
APPLY2:
SITES2
GATECODE
cend:
* = $dff6
side:    .byte $80
cur:     .byte 0
pending: .byte 0
par:     .byte 0
"""

# KERNAL NMI ($FE43: SEI, JMP ($0318)) inside the window. X = demo's $01.
# wait loop variants, same length: side 1 skips the sides-2+ code (no extra cycles: its loop
# must stay within 2 raster lines per window)
ONE_PAR = """        bne pk               ; (Z=0 here) no line parity on side 1
        .byte 0, 0, 0, 0, 0
pk:"""
TWO_PAR = """        txa                  ; window line L+2 has the parity of L
        eor par
        lsr a
        bcs again            ; wrong parity: wait for the next line
pk:"""
ONE_Q = """        cpx $d012
        bne again            ; the line changed while deciding: start over
        beq qs1
qs0:    .byte 0, 0, 0, 0, 0, 0, 0   ; (qs0+1: sentinel operand of sides 2+, unused here)"""
TWO_Q = """qs0:    sta $0100            ; re-armed on every pass
        cpx $d012
        beq qs0              ; wait out line L+1 too (the sample NMI line on side 2)
        inx
        cpx $d012
        bne again            ; not L+1: an interrupt took us further, start over"""

FRES2_SRC = r"""
* = NMIORG
NMIT:   stx $01              ; demo's memory config back (16K mode stays: invisible with
        tsx                  ; HIRAM=0); the NMI returns to rsp1, which restarts the window
        lda #<rsp1           ; (on lines of the other parity)
        sta $0102,x
        jmp ($fffa)
res2end:
"""

FRES_SRC = r"""
* = RESORG
SEND:   ldx #0
        stx pending          ; zp flags are scratch: always (re)set them here
PLUGCHK
        cmp #$f0
        bcc snext            ; any file command = the next file of the stream
        cmp #$ff
        beq sdone            ; drive reset -> ignore
        and #$0f             ; $f0+n : disk side n, file numbering restarts
        asl a
        asl a
        asl a
        ora #$80
ssd:    sta side
        stx cur
SITES1
PLUGSIDE
snext:  inc pending
sdone:  rts
FEND:   lda ent              ; the load address for the depacker only now: demos'
        sta SRC0             ; IRQs use this zero page while a (long) load runs
        lda ent+1
        sta SRC1
        lda #$04
        sta $de02
VRESTORE
PEND:   pla
        tay
        pla
        tax
pdone:  lda #$c0             ; done: N=1 and C=1 (builds test either)
        sec
        rts
POLL:   lda pending
        beq pdone
doload: txa
        pha
        tya
        pha
        lsr pending
VSET
        jmp FETCH
resend:
"""


def chain(pos, la, data):
    """Segments of one file for a stream position pos (absolute ROM offset, 4-aligned)."""
    n = len(data)
    if n < 4: raise ValueError('файл короче 4 байт ($%04X)' % la)
    segs = []                                   # (target, bytes)
    k = n // 4 * 4
    for o in range(0, k, 1024):
        segs.append((la + o, data[o:min(k, o + 1024)]))
    if n % 4: segs.append((la + n - 4, data[n - 4:]))
    segs.append((ENT, bytes([la & 255, la >> 8, 0, 0])))
    out = bytearray()
    for j, (t, d) in enumerate(segs):
        g = len(d) // 4
        y = (pos + len(out) + 4) & 255           # index of the first data group
        p = (t - y) & 0xffff
        out += bytes([p & 255, p >> 8, (256 - g) & 255, 0 if j == len(segs) - 1 else 1]) + d
    return bytes(out)


def sources(prof, logic, v318, v319, free2):
    """DF, RES, RES2 sources + NMIT origin."""
    plug = logic.get('plug')
    rs = FRES_SRC.replace('PLUGCHK', ('        cmp #$%02x\n        beq snxs' % plug) if plug is not None else '')
    rs = rs.replace('PLUGSIDE', ('snxs:   lda side             ; drive plugin = "wait for next disk"\n'
                                 '        adc #7               ; C=1 here -> side+1 (+8)\n        bne ssd') if plug is not None else '')
    # NMIT where its low byte equals the resident's byte at $0318: then only $0319 changes
    org = None
    for o in range(free2[0], free2[1] - 11 + 1):
        if o & 255 == v318: org = o
    if org is not None:
        rs = rs.replace('VRESTORE', '        lda #$%02x\n        sta $0319\n' % v319)
        rs = rs.replace('VSET', '        lda #>NMIT\n        sta $0319\n')
    else:
        org = free2[0]
        rs = rs.replace('VRESTORE', '        lda #$%02x\n        sta $0318\n        lda #$%02x\n        sta $0319\n' % (v318, v319))
        rs = rs.replace('VSET', '        lda #<NMIT\n        sta $0318\n        lda #>NMIT\n        sta $0319\n')
    if logic.get('replay'):
        rs = rs.replace('SITES1', '        jmp APPLY2\n')
        df = FDF_SRC.replace('SITES2', HOOK)
    else:
        sites = list(logic.get('sites', []))
        groups = [list(g) for g in (logic.get('groups') or [[x] for x in sites])] if sites else []
        if groups:
            code = '        ldx #$fb\n        lda #0\n'
            for i, g in enumerate(groups):
                code += '        cpx $%04x\n        bne nb%d\n' % (g[0], i)
                code += ''.join('        sta $%04x\n' % a for a in g) + 'nb%d:\n' % i
            rs = rs.replace('SITES1', '        jmp APPLY2\n')
            df = FDF_SRC.replace('SITES2', code + '        rts\n')
        else:
            rs = rs.replace('SITES1', '        rts\n')
            df = FDF_SRC.replace('SITES2', '        rts\n')
    return df, rs, FRES2_SRC, org


INST_SRC = r"""
* = $0100
; replay installer: loaded and run by the side-change hook (APPLY2). The next three files of the
; stream: receive handler, receive groups (at their source addresses; the part copies them to
; $F6F3/$FD00) and JSR WAIT for $2FD7. No more loads until the part's end: the installer of the
; replay runtime goes to the end of $DF00; WAIT runs it at the end of the part's set-up, when the
; music NMI of the parts before is off - while this hook runs, it still plays (code in $0800-$18EA).
SITES
        jsr doload
        jsr doload
        jsr doload
        ldx #STUBLEN
c:      lda stubsrc-1,x
        sta STORG-1,x
        dex
        bne c
        rts
stubsrc:
"""

# wait gate: a load call of the demo's main thread (JSR target, patched in a packed literal)
# that may start file `cur` of this side only when a flag allows it: wait='bvs' - while bit 6
# of (addr) is set (BIT/BVS), otherwise while (addr) != val. The cartridge loads faster than
# the drive; Next Round side 2: file 20 ($C000-$CFFF) must not come before the end of the
# first sample (job flag $B400: $4C as loaded -> $01 from the NMI -> $00 from the IRQ) - on
# disk it comes 19 frames after it.
WG_SRC = """WG%d:    lda cur              ; wait gate: load of file %d waits for ($%04x)
        cmp #%d
        bne wg%dx
wg%dw:   %s
wg%dx:   jmp $%04x
"""


def _wgates(logic):
    out = ''
    for i, g in enumerate(logic.get('wait_gates') or []):
        if g.get('wait') == 'bvs':
            w = 'bit $%04x\n        bvs wg%dw' % (g['addr'], i)
        else:
            w = 'lda $%04x\n%s        bne wg%dw' % (g['addr'], ('        cmp #$%02x\n' % g['val']) if g['val'] else '', i)
        out += WG_SRC % (i, g['cur'], g['addr'], g['cur'], i, i, w, i, g['target'])
    return out


HOOK = """        jsr doload           ; replay installer = next file, at $0100
        jmp $0100
"""
NOHOOK = "        rts\n" + "        nop\n" * 5      # same length: gates stay where they are


def build(out_fn, a, files_by_side, name, logic):
    import conv as C, build_crt as B
    prof = a['prof']
    img = bytearray(a['snap'])
    def put(x, bs):
        for i, b in enumerate(bs): img[x + i] = b
    J = lambda t: [0x4c, t & 255, t >> 8]
    put(a['p_detect'], J(a['p_after_detect']))
    put(a['p_wait'], J(a['copyloop']))
    put(a['p_end'] + 9, [0x00])
    put(a['p_ntsc'], J(a['p_end']))
    R = lambda x: x + a['res_off']
    v318, v319 = img[R(0x318)], img[R(0x319)]
    res0 = bytes(a['snap'][a['res_off'] + 0x200:a['res_off'] + 0x400])
    lgs = logic.get('load_gates') or []
    for lg in lgs:
        la, data = files_by_side[lg['side']][1][lg['need_file']]
        lg['_marker'] = lg.get('marker') or C.depack_marker(res0, la, data, prof)
    DFS, RSS, R2S, nmiorg = sources(prof, logic, v318, v319, prof['free2'])
    syms = dict(VARS)
    syms.update({'P': prof['hdr'], 'SRC0': prof['src'], 'SRC1': prof['src'] + 1, 'RESORG': prof['free'][0],
                 'NMIORG': nmiorg, 'BANK0': STREAM0 // 16384, 'PAGE0': 0x80 + STREAM0 % 16384 // 256, 'Y0': 0})
    wgs = logic.get('wait_gates') or []
    gnames = ['LG%d' % i for i in range(len(lgs))] + ['WG%d' % i for i in range(len(wgs))]
    for kk in ('NMIT', 'FETCH', 'APPLY2', 'FEND', 'doload', 'rsp', 'rsp1', 'GATE', 'GB') + tuple(gnames):
        syms.setdefault(kk, 0xdfff)
    gtxt = C._gate(logic)
    # wait loop: side 1 (and single-image builds) - window in the line after the decision;
    # sides 2+ - two lines ahead on one line parity (Next Round side 2: sample NMIs in every 2nd
    # line from cycle ~10 to ~50 leave no time to decide after them for the next line)
    one = lambda t: t.replace('BADL', '$07').replace('PARV', ONE_PAR).replace('QV', ONE_Q)
    two = lambda t: t.replace('BADL', '$06').replace('PARV', TWO_PAR).replace('QV', TWO_Q)
    DFS = one(DFS)
    if logic.get('replay'):
        # two $DF00 images: side 1 (boot: replay hook at APPLY2, no gates) and sides 2+ (put back by
        # the end copier: APPLY2 = RTS, the gates). The side-2 gate without its RTS goes before
        # APPLY2 in both images (same address), its RTS is APPLY2's; the load gates' waits too.
        pre = gtxt[:-len('        rts\n')] if gtxt.endswith('        rts\n') and 'GB:' not in gtxt else ''
        DFS = DFS.replace('GATEPRE', pre).replace('GATECODE', '')
        D2S = two(FDF_SRC).replace('GATEPRE', pre).replace('SITES2', '        rts\n').replace('side:    .byte $80', 'side:    .byte $88')
        D2S = D2S.replace('GATECODE', ('' if pre else gtxt) + C._lgates(logic, D2S) + _wgates(logic))
    else:
        DFS = DFS.replace('GATEPRE', '').replace('GATECODE', gtxt + C._lgates(logic, DFS) + _wgates(logic))
        D2S = None
    syms2 = dict(syms)
    for _ in range(3):
        df, y = assemble(DFS, syms); syms.update(y)
        rs, y = assemble(RSS, syms); syms.update(y)
        r2, y = assemble(R2S, syms); syms.update(y)
        if D2S:
            for k in ('NMIT', 'FEND', 'doload'): syms2[k] = syms[k]
            df2, y = assemble(D2S, syms2); syms2.update(y)
    gsyms = syms2 if D2S else syms                   # gate addresses: the image of sides 2+
    for k in ['GATE'] + gnames:
        if k in gsyms: syms[k] = gsyms[k]
    sz = {'df': (syms['cend'], CODE_END), 'res': (syms['resend'], prof['free'][1]), 'nmit': (syms['res2end'], prof['free2'][1])}
    if D2S:
        sz['df2'] = (syms2['cend'], CODE_END)
        for k in ('FETCH', 'APPLY2', 'rsp', 'rsp1', 'SEG', 'side', 'cur', 'pending') + (('GATE',) if pre else ()):
            if syms[k] != syms2[k]: raise ValueError('быстрый загрузчик: страница $DF00 сторон 2+ сдвинута (%s)' % k)
    logic['fast_sizes'] = sz
    for k, (e, lim) in sz.items():
        if e > lim: raise ValueError('быстрый загрузчик: %s не помещается ($%04X > $%04X)' % (k, e, lim))
    # demo patches: part starts -> gates
    for i, lg in enumerate(lgs):
        sl = files_by_side[lg['side']][1]; la, data = sl[lg['file']]
        p = data.find(lg['pattern'])
        if p < 0 or data.find(lg['pattern'], p + 1) >= 0:
            raise ValueError('load gate: образец %s не найден' % lg['pattern'].hex())
        q = p + lg.get('off', 0); ga = syms['LG%d' % i]
        if data[q] not in (0x20, 0x4c) or data[q + 1] | data[q + 2] << 8 != lg['target']:
            raise ValueError('load gate: по смещению нет JSR/JMP $%04x' % lg['target'])
        data = bytearray(data); data[q + 1] = ga & 255; data[q + 2] = ga >> 8
        sl[lg['file']] = (la, bytes(data))
    for i, wg in enumerate(wgs):
        sl = files_by_side[wg['side']][1]; la, data = sl[wg['file']]
        p = data.find(wg['pattern'])
        if p < 0 or data.find(wg['pattern'], p + 1) >= 0:
            raise ValueError('wait gate: образец %s не найден' % wg['pattern'].hex())
        q = p + wg.get('off', 0); ga = syms['WG%d' % i]
        if data[q] not in (0x20, 0x4c) or data[q + 1] | data[q + 2] << 8 != wg['target']:
            raise ValueError('wait gate: по смещению нет JSR/JMP $%04x' % wg['target'])
        data = bytearray(data); data[q + 1] = ga & 255; data[q + 2] = ga >> 8
        sl[wg['file']] = (la, bytes(data))
    g = logic.get('gate')
    if g:
        sl = files_by_side[g['side']][1]; la, data = sl[g['file']]
        p = data.find(g['pattern'])
        if p < 0 or data.find(g['pattern'], p + 1) >= 0: raise ValueError('gate: образец не найден')
        data = bytearray(data); data[p + 1] = syms['GATE'] & 255; data[p + 2] = syms['GATE'] >> 8
        sl[g['file']] = (la, bytes(data))
    # resident
    put(R(prof['send']), J(syms['SEND'])); put(R(prof['poll']), J(syms['POLL']))
    if prof['bvc']: put(R(prof['bvc']), [0x00])
    for x in range(prof['free'][0], syms['resend']): img[R(x)] = rs[x]
    for x in range(nmiorg, syms['res2end']): img[R(x)] = r2[x]
    # stream: files in load order (+ replay installer, handler, groups, JSR WAIT after side 0)
    rp = logic.get('replay')
    if rp:
        import replay as RP
        cfg = rp.get('cfg', RP.NRP)
        frames = rp['frames']; ls, le = rp['loop']
        sites = list(logic.get('sites', [])) + cfg['extra_sites']
    rom = bytearray(b'\xff' * (64 * 16384))
    rt_pos = 0
    for _ in range(3):                       # later passes: runtime/stream position known
        if rp:
            str_pos = rt_pos + 256
            stream, lb, endb = RP.layout_stream(frames, ls, le, str_pos)
            parts = replay_parts(cfg, syms, rt_pos // 16384, 0x8000 + rt_pos % 16384, sites, (str_pos, lb, endb))
        order = []
        for si, (sid, files) in enumerate(files_by_side):
            if (sid & 0x0f) != si: raise ValueError('стороны не по порядку ($F0, $F1, ...)')
            order += [('%d/%d' % (si, i),) + tuple(files[i]) for i in load_order(logic, si, len(files))]
            if si == 0 and rp:
                order += [('inst', 0x100, parts['inst']), ('handler', cfg['handler_src'], parts['handler']),
                          ('groups', cfg['groups_src'], parts['groups']), ('align', cfg['align']['site'], parts['align'])]
        pos = STREAM0; layout = []
        for tag, la, data in order:
            c = chain(pos, la, data)
            if pos + len(c) > len(rom): raise ValueError('не помещается в 1 МБ EasyFlash')
            rom[pos:pos + len(c)] = c; layout.append((tag, pos, len(c))); pos += len(c)
        rt_pos = (pos + 255) & ~255
        if rt_pos % 16384 == 16384 - 256: rt_pos += 256      # runtime page and stream start: one bank
    if rp:
        rom[rt_pos:rt_pos + 256] = parts['rtpage']
        if str_pos + len(stream) > len(rom): raise ValueError('запись потока не помещается в 1 МБ (%d КБ)' % ((str_pos + len(stream)) // 1024))
        rom[str_pos:str_pos + len(stream)] = stream
        pos = str_pos + len(stream)
        # $DF00 for side 2 on: put back by the end copier; stream position = side 2, file 0
        p1 = [x for x in layout if x[0] == '1/0'][0][1]
        syms2.update({'BANK0': p1 // 16384, 'PAGE0': 0x80 + p1 % 16384 // 256, 'Y0': p1 & 255})
        for _ in range(2):
            df2, y2 = assemble(D2S, syms2); syms2.update(y2)
        logic['_df2'] = bytes(df2.get(0xdf00 + i, 0) for i in range(256)); logic['_rp_stub'] = parts['stub']; logic['_rp_inst'] = parts['inst']
        logic['replay_info'] = {'frames': le, 'loop': (ls, le), 'bytes': len(stream), 'rtlen': parts['rtlen'],
                                'storg': parts['storg'], 'LB': lb, 'ENDB': endb, 'stream': str_pos, 'wait': parts['wait'],
                                'TYPE': parts['rtsyms']['TYPE'], 'R': parts['rtsyms']['R'], 'ENDT': parts['rtsyms']['ENDT']}
    logic['fast_layout'] = layout
    # boot image + $DF00 image + stub + reset in bank 0
    pages = a['pages']
    stub, ssyms = assemble(C.STUB_SRC, {'DFIMG': C.DFIMG, 'NPAGES': len(pages), 'ENTRY': a['entry']})
    stub_bytes = bytes(stub[x] for x in range(0x110, ssyms['ptab'])) + bytes(pages)
    rst, _ = assemble(B.RESET_SRC, {'STUBV': C.STUBIMG - 0xA000 + 0xE000, 'STUBLEN': len(stub_bytes)})
    def romput(bank, addr, bs):
        o = bank * 16384 + (addr - 0x8000); rom[o:o + len(bs)] = bs
    romput(0, 0x8000, b''.join(bytes(img[p*256:p*256+256]) for p in pages))
    dfimg = bytes(df.get(0xdf00 + i, 0) for i in range(256))
    romput(0, C.DFIMG, dfimg)
    romput(0, C.STUBIMG, stub_bytes)
    romput(0, C.RESET, bytes(rst.get(0xff00 + i, 0xff) for i in range(256)))
    if logic.get('_df2'): romput(0, 0xB100, logic['_df2'])
    logic['_syms'] = syms; logic['_df'] = dfimg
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


def replay_parts(cfg, syms, rt_bank, rt_off, sites, strm):
    """Replay v2 (see replay.py): runtime page for ROM (code for $DF00 + end copier at +$C0),
    receive handler, groups (+ timeline wait) for their source addresses, the 4-byte JSR WAIT
    patch, installer for $0100 (with the stub for the end of $DF00). strm: (STRA, LB, ENDB)."""
    import replay as RP
    stra, lb, endb = strm
    if stra // 16384 != rt_bank: raise ValueError('replay: поток должен начинаться в банке runtime')
    cop, _ = assemble(RP.COPIER_SRC, {'SIDEVAR': syms['side'], 'ENDADDR': cfg['end'], 'DF2PAGE': 0xB1})
    cimg = bytes(cop.get(i, 0) for i in range(0x100, max(cop) + 1))
    rsym = {'RTORG': 0xdf00, 'P': syms['P'], 'STRB': rt_bank, 'LB': lb, 'ENDB': endb, 'AFTER': cfg['after_groups'],
            'CLEN': len(cimg), 'CBANK': rt_bank, 'CROM': rt_off + 0xc0}
    out, rs = assemble(RP.RT2_SRC, rsym)
    rtcode = bytes(out.get(i, 0) for i in range(0xdf00, max(out) + 1))
    if len(rtcode) > 0xc0 or len(cimg) > 0x40: raise ValueError('replay: page overflow (%d)' % len(rtcode))
    al = cfg['align']
    l0, l1 = al['copy_lines']
    if l0 != 256 or not l0 < l1 <= 312: raise ValueError('replay: copy_lines')
    ssym = {'RTBANK': rt_bank, 'RTROM': rt_off, 'RTORG': 0xdf00, 'RTLEN': len(rtcode), 'P': syms['P'],
            'STRA': 0x8000 + stra % 16384, 'STORG': 0xdf00, 'LINE1': l1 & 255}
    st, _ = assemble(RP.STUB2_SRC, ssym)
    n = max(st) + 1 - 0xdf00
    storg = syms['side'] - n
    ssym['STORG'] = storg
    st, _ = assemble(RP.STUB2_SRC, ssym)
    stub = bytes(st.get(i, 0) for i in range(storg, storg + n))
    if 0xdf00 + len(rtcode) > storg: raise ValueError('replay: установщик пересекается с runtime ($%X > $%X)' % (0xdf00 + len(rtcode), storg))
    hs, _ = assemble(RP.HANDLER2_SRC, {'HORG': cfg['handler'], 'TYPE': rs['TYPE'], 'GET1': rs['GET1'], 'ENDT': rs['ENDT'],
                                       'NODATA': cfg['nodata'], 'HTAIL': cfg['header_tail']})
    hb = bytes(hs.get(i, 0) for i in range(cfg['handler'], max(hs) + 1))
    assert hs.get(0xf702) == 0x2c and hs.get(0xf703) == 0x12, 'replay: $F702 layout'
    if cfg['handler'] + len(hb) > cfg['handler_max']: raise ValueError('replay: handler too long')
    gs, gy = assemble(RP.GROUPS2_SRC, {'GORG': cfg['groups'], 'R': rs['R'], 'ORIG': al['orig'], 'STORG': storg,
                                       'COUNTER': al['counter'], 'TARGET': al['target']})
    gb = bytes(gs.get(i, 0) for i in range(cfg['groups'], max(gs) + 1))
    if cfg['groups'] + len(gb) > cfg['after_groups'] or gy['RJ'] != cfg['groups'] + 2: raise ValueError('replay: groups layout')
    for k in range(8): assert gb[9 * k] == 0xa2 and gb[9 * k + 1] == 8 - k, 'replay: group %d' % k
    wait = gy['WAIT']
    alfile = bytes([0x20, wait & 255, wait >> 8, al['next']])
    sites = [x for x in sites if not cfg['handler_src'] <= x < cfg['handler_src'] + len(hb)]
    sites_src = ('        lda #0\n' + ''.join('        sta $%04x\n' % x for x in sites)) if sites else ''
    isrc = INST_SRC.replace('SITES', sites_src) + ''.join('        .byte $%02x\n' % b for b in stub)
    ins, _ = assemble(isrc, {'doload': syms['doload'], 'STUBLEN': len(stub), 'STORG': storg})
    inst = bytes(ins.get(i, 0) for i in range(0x100, max(ins) + 1))
    if len(inst) > 0x60: raise ValueError('replay: установщик длиннее $60 (%d)' % len(inst))
    return {'stub': stub, 'storg': storg, 'inst': inst, 'handler': hb, 'groups': gb, 'align': alfile,
            'rtlen': len(rtcode), 'rtsyms': rs, 'wait': wait,
            'rtpage': rtcode + bytes(0xc0 - len(rtcode)) + cimg + bytes(0x40 - len(cimg))}


def load_order(logic, si, n):
    """File numbers of side si in the order the demo loads them: the stream has no file table.
    logic['reloads'] = {side: [(after, file), ...]} - file loaded again right after `after`
    (Next Round side 3: file 6 again after file 20, by number: send $06, then send $15)."""
    re_ = dict((logic.get('reloads') or {}).get(si, ()))
    out = []
    for i in range(n):
        out.append(i)
        if i in re_: out.append(re_[i])
    return out


def verify(rom, a, boot, files_by_side, logic, log=print, seed=1, prob=0.002, comp=True):
    """Boot the cart, then load every file in stream order like the demo ($0236 raw / $02E4 comp,
    from the same machine state): memory must be exactly before + file (raw) or what the original
    resident depacks (comp). Random NMIs (also inside the ROM window) and IRQs are injected."""
    import random
    from ef64 import EF64
    from c64 import C64
    from bitfire import depack_range
    prof = a['prof']; random.seed(seed)
    res_orig = bytes(boot.boot_ram[0x200:0x400])
    m = EF64(rom)
    def rts(mm):
        cp = mm.cpu; cp.pc = ((cp.pull() | cp.pull() << 8) + 1) & 0xffff
    for x in (0xff84, 0xff87, 0xff8a, 0xff81): m.traps[x] = rts
    m.cpu.pc = 0xff00
    r = m.run(stop=lambda mm: mm.cpu.pc == boot.final_pc, maxsteps=60_000_000)
    if r[0] != 'stop': return False, 'картридж не дошёл до старта демки'
    m.dev_on = False
    v318, v319 = m.ram[0x318], m.ram[0x319]
    nboot = m.dfram[0xf7]                         # files of side 0 the boot has loaded already
    H = bytes([0xee, 0xfc, 0xff, 0x40])          # test handlers: INC $FFFC ; RTI
    st = {'nmi_win': 0, 'nmi': 0, 'irq': 0, 'vis': 0}
    act = [False]
    nmit = logic['_syms']['NMIT']
    def hook(mm):
        cp = mm.cpu
        if not act[0]: return
        if cp.pc in (0xfff0, 0xfff4) and mm.mode() != 'off' and (mm.p01 & 2): st['vis'] += 1
        if not (0xdf00 <= cp.pc < 0xe000 or 0x200 <= cp.pc < 0x400): return
        if nmit <= cp.pc < nmit + 11: return
        if random.random() < prob:
            if mm.p01 == 0x37: st['nmi_win'] += 1
            st['nmi'] += 1; cp.irq(0xfffa)
        elif cp.i == 0 and random.random() < prob:
            st['irq'] += 1; cp.irq(0xfffe)
    m.nmi_hook = hook
    def call(pc, av=0, p01=0x35, i=0):
        cp = m.cpu; cp.s = 0xf0; cp.push(0xff); cp.push(0xf7); cp.pc = pc; cp.a = av; cp.i = i
        m.p01 = p01
        return m.run(stop=lambda mm: mm.cpu.pc == 0xfff8, maxsteps=80_000_000)
    def prep():
        for z in range(prof['hdr'], prof['hdr'] + 5): m.ram[z] = random.randrange(256)
        m.ram[0xfffa:0xfffc] = b'\xf0\xff'; m.ram[0xfffe:0x10000] = b'\xf4\xff'
        m.ram[0xfff0:0xfff4] = H; m.ram[0xfff4:0xfff8] = H
    def cmp(exp):
        return [q for q in range(0x200, 0x10000) if exp[q] != m.ram[q]
                and not prof['hdr'] <= q < prof['hdr'] + 5 and not 0xfff0 <= q < 0xfff8 and q != 0xfffc
                and not 0xd000 <= q < 0xe000 and not 0x200 <= q < 0x400]
    def snap():
        c = m.cpu
        return (bytearray(m.ram), bytearray(m.dfram), m.bank, m.efctl, m.p01)
    def restore(s):
        m.ram[:] = s[0]; m.dfram[:] = s[1]; m.bank, m.efctl, m.p01 = s[2], s[3], s[4]
    nraw = ncomp = 0
    rpa = logic.get('replay') and __import__('replay').NRP
    for si, (sid, files) in enumerate(files_by_side):
        if si > 0:
            cmd = logic.get('trans', {}).get(si) or sid
            prep(); act[0] = True
            call(prof['raw'] + 2, cmd)          # like the demo: JSR send + wait
            act[0] = False
            if rpa and si == 1:
                stub = logic['_rp_stub']; so = logic['replay_info']['storg'] - 0xdf00
                if bytes(m.dfram[so:so + len(stub)]) != stub: return False, 'установщик воспроизведения не сработал: $DF00 %s / %s; $0100 %s / %s' % (bytes(m.dfram[so:so + len(stub)]).hex(), stub.hex(), bytes(m.ram[0x100:0x100+len(logic['_rp_inst'])]).hex(), logic['_rp_inst'].hex())
                m.dfram[:] = logic['_df2']           # what the end copier of the replay does
        for k, i in enumerate(load_order(logic, si, len(files))):
            la, data = files[i]
            if si == 0 and k < nboot: continue    # loaded by the boot
            prep(); s0 = snap(); before = bytearray(m.ram)
            ii = random.randrange(2)
            act[0] = True; call(prof['raw'], i=ii); act[0] = False
            exp = bytearray(before); exp[la:la + len(data)] = data
            d = cmp(exp)
            if d: return False, 'сторона %d файл %d (raw): %d байт отличается, с $%04X' % (si, i, len(d), d[0])
            if m.ram[prof['src']] | m.ram[prof['src'] + 1] << 8 != la:
                return False, 'сторона %d файл %d: неверный указатель распаковщика' % (si, i)
            if (m.ram[0x318], m.ram[0x319]) != (v318, v319): return False, '$0318/$0319 не восстановлены'
            if m.mode() != 'off': return False, 'картридж не выключен после загрузки'
            if m.cpu.i != ii: return False, 'флаг I после загрузки не как при вызове'
            nraw += 1
            rg = depack_range(res_orig, la, data, prof) if comp else None
            if rg is None or (rg[0] <= 0xdfff and rg[1] >= 0xd000): continue
            s1 = snap(); restore(s0)
            x = C64(); x.p01 = 0x35; x.ram[:] = before; x.ram[0x200:0x400] = res_orig
            x.ram[la:la + len(data)] = data; x.ram[prof['src']] = la & 255; x.ram[prof['src'] + 1] = la >> 8
            cp = x.cpu; cp.s = 0xf0; cp.push(0xff); cp.push(0xf7); cp.pc = prof['decomp']; cp.i = 1
            x.run(stop=lambda mm: mm.cpu.pc == 0xfff8, maxsteps=60_000_000)
            act[0] = True; call(prof['comp'], i=ii); act[0] = False
            d = cmp(x.ram)
            if d: return False, 'сторона %d файл %d (распаковка): %d байт отличается, с $%04X' % (si, i, len(d), d[0])
            ncomp += 1
            rq = (logic['_syms']['rsp'] + 1) & 255
            if any(m.dfram[q] != s1[1][q] for q in range(256) if q != rq): return False, 'сторона %d файл %d: состояние загрузчика после comp и raw разное: %s' % (si, i, ' '.join('%02x:%02x/%02x' % (q, s1[1][q], m.dfram[q]) for q in range(256) if s1[1][q] != m.dfram[q]))
    if st['vis']: return False, 'обработчик прерывания при видимом картридже (%d раз)' % st['vis']
    return True, 'загрузчик старта: %d файла; %d загрузок, %d с распаковкой; NMI %d (в окне ROM %d), IRQ %d' % (nboot, nraw, ncomp, st['nmi'], st['nmi_win'], st['irq'])
