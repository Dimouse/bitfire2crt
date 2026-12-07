"""CIA1/CIA2 timers + VIC raster IRQ, shared by the C64 emulators."""

class CIA:
    def __init__(self):
        self.ta = 0xffff; self.tb = 0xffff; self.la = 0xffff; self.lb = 0xffff
        self.cra = 0; self.crb = 0; self.icr = 0; self.mask = 0
    def tick(self, n):
        if n <= 0: return
        if self.cra & 1:
            t = self.ta - n
            while t < 0:
                self.icr |= 1
                if self.crb & 0x41 == 0x41:
                    self.tb -= 1
                    if self.tb < 0:
                        self.icr |= 2; self.tb = self.lb
                        if self.crb & 8: self.crb &= ~1
                if self.cra & 8:
                    self.cra &= ~1; t = self.la; break
                t += self.la + 1
            self.ta = t
        if self.crb & 1 and not self.crb & 0x40:
            t = self.tb - n
            while t < 0:
                self.icr |= 2
                if self.crb & 8:
                    self.crb &= ~1; t = self.lb; break
                t += self.lb + 1
            self.tb = t
    def pending(self):
        return bool(self.icr & self.mask & 0x1f)
    def read(self, r):
        if r == 4: return self.ta & 255
        if r == 5: return (self.ta >> 8) & 255
        if r == 6: return self.tb & 255
        if r == 7: return (self.tb >> 8) & 255
        if r == 0xd:
            v = self.icr | (0x80 if self.pending() else 0)
            self.icr = 0; return v
        if r == 0xe: return self.cra
        if r == 0xf: return self.crb
        return None
    def write(self, r, v):
        if r == 4: self.la = (self.la & 0xff00) | v
        elif r == 5:
            self.la = (self.la & 0xff) | v << 8
            if not self.cra & 1: self.ta = self.la
        elif r == 6: self.lb = (self.lb & 0xff00) | v
        elif r == 7:
            self.lb = (self.lb & 0xff) | v << 8
            if not self.crb & 1: self.tb = self.lb
        elif r == 0xd:
            if v & 0x80: self.mask |= v & 0x1f
            else: self.mask &= ~v & 0x1f
        elif r == 0xe:
            if v & 0x10: self.ta = self.la
            if v & 1 and not self.cra & 1: self.ta += 3     # start delay (new CIA timing)
            self.cra = v & 0xef
        elif r == 0xf:
            if v & 0x10: self.tb = self.lb
            if v & 1 and not self.crb & 1: self.tb += 3
            self.crb = v & 0xef

class Devices:
    """Mixin state for a C64-like object with .cpu (cycles, irq, i)."""
    def dev_init(self):
        self.c1 = CIA(); self.c2 = CIA()
        self.dlast = 0; self.irqflag = 0; self.vic_irq_en = 0; self.raster_cmp = 0
        self.nmi_line = False; self.nmi_latch = False; self.dev_on = False
    def dev_sync(self):
        c = self.cpu.cycles
        n = c - self.dlast
        if n <= 0: return
        old = self.dlast; self.dlast = c
        o, nl = old // 63, c // 63
        if nl != o:
            for k in range(o + 1, min(nl, o + 312) + 1):
                if k % 312 == self.raster_cmp: self.irqflag |= 1
        self.c1.tick(n); self.c2.tick(n)
        p2 = self.c2.pending()
        if p2 and not self.nmi_line: self.nmi_latch = True     # edge latched by the CPU
        self.nmi_line = p2
    def dev_step(self):
        """Call at each instruction boundary."""
        if not self.dev_on: return
        self.dev_sync()
        c = self.cpu
        if self.nmi_latch:
            self.nmi_latch = False; c.irq(0xfffa); return
        if not c.i and (self.c1.pending() or (self.irqflag & self.vic_irq_en)):
            c.irq(0xfffe)
    def dev_read(self, a):
        if 0xdc00 <= a < 0xdd00:
            self.dev_sync(); return self.c1.read(a & 15)
        if 0xdd00 <= a < 0xde00:
            self.dev_sync(); v = self.c2.read(a & 15)
            if (a & 15) == 0xd: self.nmi_line = self.c2.pending()
            return v
        if 0xd000 <= a < 0xd400:
            r = a & 0x3f
            if r == 0x19: return self.irqflag | 0x70 | (0x80 if self.irqflag & self.vic_irq_en else 0)
            if r == 0x1a: return self.vic_irq_en | 0xf0
        return None
    def dev_write(self, a, v):
        if 0xdc00 <= a < 0xdd00: self.dev_sync(); self.c1.write(a & 15, v)
        elif 0xdd00 <= a < 0xde00:
            self.dev_sync(); self.c2.write(a & 15, v)
            p2 = self.c2.pending()
            if p2 and not self.nmi_line: self.nmi_latch = True
            self.nmi_line = p2
        elif 0xd000 <= a < 0xd400:
            r = a & 0x3f
            if r in (0x11, 0x12):
                self.dev_sync(); oc = self.raster_cmp
                if r == 0x12: self.raster_cmp = (self.raster_cmp & 0x100) | v
                else: self.raster_cmp = (self.raster_cmp & 0xff) | ((v & 0x80) << 1)
                # VIC-II: changing the compare value to the current line triggers at once
                if self.raster_cmp != oc and self.raster_cmp == (self.cpu.cycles // 63) % 312: self.irqflag |= 1
            elif r == 0x19: self.irqflag &= ~v & 0x0f
            elif r == 0x1a: self.vic_irq_en = v & 0x0f
