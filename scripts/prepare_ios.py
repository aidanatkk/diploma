"""Stage only application sources; never package the repo, vaults or virtualenvs."""
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]


def stage(root=ROOT):
    destination = root / '.ios-build' / 'app'
    destination.mkdir(parents=True, exist_ok=True)
    paths = [root / 'main.py']
    paths += [p for p in (root / 'sfera').glob('*.py') if p.name != 'server.py']
    paths += [p for p in (root / 'appdata').iterdir() if p.suffix in ('.png', '.json')]
    expected = {p.relative_to(root) for p in paths}
    # This is a generated staging directory, never the user's source/data directory.
    for previous in destination.rglob('*'):
        if previous.is_file() and previous.relative_to(destination) not in expected:
            previous.unlink()
    for source in paths:
        target = destination / source.relative_to(root)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    return destination


if __name__ == '__main__':
    print(stage())
