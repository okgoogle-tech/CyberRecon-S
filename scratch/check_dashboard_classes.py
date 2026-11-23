import re

with open('CyberRecon-S/src/cyberrecon/templates/dashboard.html', encoding='utf-8') as fp:
    text = fp.read()

classes = set()
for match in re.finditer(r'class="([^"]+)"', text):
    for c in match.group(1).split():
        if not c.startswith('{{'):
            classes.add(c)

css = ''
for f in ['tokens.css', 'base.css', 'motifs.css', 'components.css', 'pages/dashboard.css']:
    with open(f'CyberRecon-S/src/cyberrecon/static/css/{f}', encoding='utf-8') as fp:
        css += fp.read()

missing = []
for c in sorted(classes):
    if not re.search(r'\.' + re.escape(c) + r'\b', css):
        missing.append(c)

print('Missing classes count:', len(missing))
print('Missing classes:', missing)
