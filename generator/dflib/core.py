"""Challenge base class and shared helpers."""
import re
import textwrap


class Ctx:
    def __init__(self, flag, rng, out, fmt, meta):
        self.flag = flag      # full flag string
        self.rng = rng        # random.Random
        self.out = out        # pathlib.Path -> challenge files/ dir
        self.fmt = fmt        # e.g. "DFCTF{%s}"
        self.meta = meta      # private dict saved to private/meta.json

    def fake(self, body):
        """A decoy that looks like a flag but is not the real one."""
        return self.fmt % body

    def write(self, name, data):
        p = self.out / name
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
        return p


def flag_regex(fmt):
    pre, _, post = fmt.partition('%s')
    return re.escape(pre) + r'[A-Za-z0-9_\-!.]+' + re.escape(post)


def find_flags(fmt, data):
    if isinstance(data, bytes):
        data = data.decode('latin-1')
    return re.findall(flag_regex(fmt), data)


class Challenge:
    num = 0
    key = ''
    title = ''
    level = ''          # Easy / Medium / Hard / Insane
    points = 0
    words = ''          # leet words used as the start of the random flag body
    files = []          # handout file names
    tools = []          # (tool, purpose)
    hints = []          # progressive hints
    story = ''

    @property
    def folder(self):
        return '%02d_%s_%s' % (self.num, self.level.lower(), self.key)

    def build(self, ctx):
        raise NotImplementedError

    def solve(self, d, meta, fmt):
        """Recover the flag from the handout directory d. Returns flag string."""
        raise NotImplementedError

    def walkthrough(self, flag, meta):
        raise NotImplementedError

    # ------------------------------------------------------------------ text
    def description_txt(self, fmt):
        return '\n'.join([
            '=' * 66,
            ' [%02d] %s' % (self.num, self.title),
            '=' * 66,
            ' Category   : Digital Forensics',
            ' Difficulty : %s' % self.level,
            ' Points     : %d' % self.points,
            ' Files      : %s' % ', '.join(self.files),
            ' Flag format: %s' % (fmt % '...'),
            '',
            'DESCRIPTION',
            '-----------',
            '\n\n'.join(textwrap.fill(' '.join(p.split()), 66)
                        for p in textwrap.dedent(self.story).strip().split('\n\n')),
            '',
        ])

    def hints_txt(self):
        costs = [0, 10, 20, 30]
        lines = []
        for i, h in enumerate(self.hints):
            c = int(self.points * costs[min(i, 3)] / 100)
            lines.append(' Hint %d (cost: %s): %s' % (i + 1, '%d pts' % c if c else 'free', h))
        return '\n'.join(lines)

    def solution_txt(self, fmt, flag, meta):
        tools = '\n'.join(' - %s\n     -> %s' % (t, p) for t, p in self.tools)
        return '\n'.join([
            self.description_txt(fmt),
            'TOOLS REQUIRED (all open source)',
            '--------------------------------',
            tools,
            '',
            'HINTS',
            '-----',
            self.hints_txt(),
            '',
            'STEP-BY-STEP SOLUTION',
            '---------------------',
            textwrap.dedent(self.walkthrough(flag, meta)).strip('\n'),
            '',
            'FLAG',
            '----',
            ' ' + flag,
            '',
        ])
