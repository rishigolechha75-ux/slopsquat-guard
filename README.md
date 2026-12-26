# slopsquat-guard

Stops `pip` and `uv` from installing packages that an AI made up.

AI coding tools sometimes tell you to install a package that doesn't exist. Usually you just get an
error. But anyone can register a name on PyPI, so attackers look for the names that AI tools invent,
register them, and wait. It's called slopsquatting.

This sits between pip and PyPI, and checks every package before pip is allowed to see it.

```
$ slopguard run -- pip install flask-gpt-auth-helper
BLOCK  flask-gpt-auth-helper: does not exist on PyPI.
ERROR: No matching distribution found for flask-gpt-auth-helper
```

## Try it

Python 3.10 or newer. There's nothing else to install.

```bash
pip install git+https://github.com/rishigolechha75-ux/slopsquat-guard

slopguard run -- pip install flask         # put this in front of any pip or uv command
slopguard check flask some-package         # just look up some names
slopguard check -r requirements.txt
slopguard check --text answer.md           # the packages an AI's answer tells you to install
```

To protect everything, leave it running and point pip at it:

```bash
slopguard serve
pip config set global.index-url http://127.0.0.1:8377/simple/
```

That covers AI agents that run pip by themselves, too.

## What it checks

**Blocked**

- The name doesn't exist on PyPI. It suggests what you may have meant.
- It's on Datadog's list of known malicious packages.
- It's already part of Python, like `sqlite3`.

**Held until you say yes**

- The project is less than 90 days old. If somebody registers a name because AI tools keep inventing it,
  it will be new.
- The name is nearly the same as a much more popular one, and the project isn't well established.

If you've looked at a held package and it's fine, run `slopguard allow its-name`.

**Left out**

- Files uploaded in the last 7 days. If a popular project gets hacked, the bad version is usually found
  within days. Until then you get the version before it.

The 15,000 most downloaded packages skip the age and name checks, but not the others. If PyPI can't be
reached, nothing gets installed.

## Do models really do this?

I asked two small open models, running on a laptop, which packages they'd install for 122 different
jobs, five times each.

| | Qwen2.5-Coder 0.5B | Qwen2.5-Coder 1.5B |
|---|---|---|
| Answers with an install command (of 610) | 222 | 584 |
| Commands with a package that doesn't exist | 85 (38%) | 85 (15%) |
| Different names made up | 228 | 68 |
| Made up more than once for the same job | 20 | 9 |

The last row is the worrying one. A name that keeps coming back is worth registering.

These are small models, and large ones do better. A
[study of 16 models](https://arxiv.org/abs/2406.10279) found the same problem in all of them, at very
different rates.

The guard stops every name that doesn't exist, by definition. The invented names aren't in this
repository, because a list of them would mostly help attackers.

## Does it get in the way?

I ran 1,000 random PyPI projects through it, leaving out the 15,000 popular ones. 861 went through. 90
were held for being new, 43 had no files at all, and 6 had a name too close to a popular one. In normal
use you'd see far fewer, since most of what people install is popular.

The name check is the weakest part. Of 1,816 names used by known malware, it would have caught 106. The
rest don't look like anything popular, and it's up to the other checks to stop them.

## What it can't do

- It can't tell whether a package is *safe*. An attacker who registers a name and waits 90 days gets past
  the age check.
- It only sees what goes through it. `pip install --index-url ...`, a git address or a downloaded file
  goes around it.
- It's only for PyPI, not npm or anything else.
- Leaving out new files also delays security fixes by a week. `slopguard allow` turns that off for one
  package.
- Most of the malicious names have been removed from PyPI, so I couldn't test how many the age check
  would have caught.

## Run the checks

```bash
pip install -r requirements-dev.txt && pip install -e .
pytest                              # 54 tests, some with real pip and a small fake PyPI
python -m bench.real_names          # needs the internet
```

`bench/ask_models.py` asks the models. It needs `torch` and `transformers`. Results are in `reports/`.

## Finding your way around

| | |
|---|---|
| `slopguard/guard.py` | the rules. Start here |
| `slopguard/proxy.py` | the index that pip talks to |
| `slopguard/names.py` | spotting names that look alike |
| `slopguard/sources.py` | PyPI and the lists |
| `slopguard/extract.py` | finding install commands in text |

[WALKTHROUGH.md](WALKTHROUGH.md) explains the less obvious parts.

The list of popular packages comes from [top-pypi-packages](https://github.com/hugovk/top-pypi-packages),
and the malware list from
[Datadog](https://github.com/DataDog/malicious-software-packages-dataset) (Apache 2.0). Both are
downloaded when needed.

MIT licensed.
