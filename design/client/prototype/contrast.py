# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
#
# Run: python3 contrast.py  (prints every pair below its minimum; exit code 1 when one fails)
# WCAG 2.1 contrast of the prototype's colour pairs; alpha colours are flattened on their backdrop.
import re
def rgb(c):
    c = c.strip()
    if c.startswith('#'):
        c = c[1:]
        if len(c) == 3: c = ''.join(x * 2 for x in c)
        return [int(c[i:i + 2], 16) for i in (0, 2, 4)] + [1.0]
    v = [float(x) for x in re.findall(r'[\d.]+', c)]
    return v[:3] + [v[3] if len(v) > 3 else 1.0]
def over(fg, bg):
    f, b = rgb(fg) if isinstance(fg, str) else fg, rgb(bg) if isinstance(bg, str) else bg
    a = f[3]
    return [f[i] * a + b[i] * (1 - a) for i in range(3)] + [1.0]
def lum(c):
    def ch(v):
        v /= 255
        return v / 12.92 if v <= .03928 else ((v + .055) / 1.055) ** 2.4
    return .2126 * ch(c[0]) + .7152 * ch(c[1]) + .0722 * ch(c[2])
def ratio(fg, bg, backdrop=None):
    b = over(bg, backdrop) if backdrop else rgb(bg)
    f = over(fg, b)
    a, c = sorted((lum(f), lum(b)), reverse=True)
    return (a + .05) / (c + .05)
def hexof(c, backdrop=None):
    v = over(c, backdrop) if backdrop else rgb(c)
    return '#%02x%02x%02x' % tuple(round(x) for x in v[:3])
T = dict(rail='#0e0f23', panel='#161831', chat='#1b1e3c', raised='#272b55', field='#111329',
         text='#eef0ff', text2='#b9bde3', text3='#9297c4', brand='#4f5bff', brandtext='#a9b0ff',
         teal='#3ad6b5', tealbg='rgba(58,214,181,.14)', orange='#ffa23e', orangebg='rgba(255,162,62,.14)',
         danger='#ff8089', dangerbg='rgba(255,128,137,.13)', active='rgba(110,122,255,.2)', hover='rgba(160,170,255,.07)',
         borderstrong='rgba(170,180,255,.5)')
# (label, fg, bg, backdrop, minimum)
PAIRS = []
for bg in ('rail', 'panel', 'chat', 'raised', 'field'):
    for fg in ('text', 'text2', 'text3'):
        PAIRS.append((f'{fg} on {bg}', T[fg], T[bg], None, 4.5))
PAIRS += [
 ('link and own name on chat', T['brandtext'], T['chat'], None, 4.5),
 ('link on panel', T['brandtext'], T['panel'], None, 4.5),
 ('contact name on chat', '#ffb39a', T['chat'], None, 4.5),
 ('primary button label', '#ffffff', T['brand'], None, 4.5),
 ('selected row text', T['text'], T['active'], T['panel'], 4.5),
 ('selected row preview', T['text3'], T['active'], T['panel'], 4.5),
 ('hovered message text', T['text'], T['hover'], T['chat'], 4.5),
 ('verified chip', T['teal'], T['tealbg'], T['chat'], 4.5),
 ('warning chip', T['orange'], T['orangebg'], T['panel'], 4.5),
 ('info chip', T['brandtext'], T['active'], T['panel'], 4.5),
 ('danger text on chat', T['danger'], T['chat'], None, 4.5),
 ('danger text on panel', T['danger'], T['panel'], None, 4.5),
 ('keys-changed bar text', T['text2'], T['dangerbg'], T['chat'], 4.5),
 ('unread badge', '#1d1300', T['orange'], None, 4.5),
 ('disabled button label (exempt)', T['text3'], T['raised'], None, 0),
 ('answer button label', '#ffffff', '@GO', None, 4.5),
 ('decline button label', '#ffffff', '@END', None, 4.5),
 ('share bar text', '#ffffff', '@END', None, 4.5),
 ('muted call button icon', '#ffb3b9', '#4a1c26', None, 3),
 ('deafened line on call stage', '#ffb3b9', '#0a0b1c', None, 4.5),
 ('field border on panel (non-text)', T['borderstrong'], T['panel'], None, 3),
 ('focus ring on chat (non-text)', '#ffffff', T['chat'], None, 3),
 ('teal ring on call stage (non-text)', T['teal'], '#0a0b1c', None, 3),
]
if __name__ == '__main__':
    import sys
    go, end = '#197f56', '#d1343b'
    av = ['#be4460', '#2b7699', '#9c650c', '#6b5ad0', '#28805e']
    bad = 0
    rows = [(l, f, b.replace('@GO', go).replace('@END', end), bd, m) for l, f, b, bd, m in PAIRS]
    rows += [(f'avatar initial on c{i+1}', '#ffffff', c, None, 4.5) for i, c in enumerate(av)]
    for l, f, b, bd, m in rows:
        r = ratio(f, b, bd)
        if r < m: bad += 1; print('FAIL %-36s %.2f < %s' % (l, r, m))
    print('pairs', len(rows), 'fail', bad)
    sys.exit(1 if bad else 0)
