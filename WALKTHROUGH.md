# How it works

Longer notes on the parts that aren't obvious from the code.

## Why check at the index

You could scan `requirements.txt`, or watch for `pip install` in a chat. Both miss things. A package can
need other packages, and an AI agent can run any command it likes.

But before pip or uv can install anything, they have to ask an index for the list of that package's
files. So `slopguard` pretends to be the index. It gets the real list from PyPI, decides, and passes it
on, or says no. Packages needed by other packages go the same way. The files themselves still come from
PyPI, and pip still checks their hashes.

`slopguard run` starts that index on a free port, points pip and uv at it through environment variables,
and shuts it down afterwards. It also clears settings that would add a second index, because pip would
happily use that one instead.

## The rules, in order

1. Known malware is blocked. A person can't override this one.
2. Names from Python's own library, like `sqlite3`, are blocked. There's nothing to install, and somebody
   may have registered the name.
3. If PyPI has never heard of it, it's blocked.
4. If it's one of the 15,000 most downloaded packages, or you've allowed it, the next checks are skipped.
5. Projects less than 90 days old are held. This is the rule that matters for made-up names. An attacker
   has to register the name *after* models start inventing it, so it will be new.
6. If the name is very close to a popular one, it's held, unless the project is over two years old and
   has at least five releases.

After that, files uploaded in the last 7 days are left out of the list. This is for the other kind of
attack, where somebody steals the account of a real, popular project and uploads a bad version. Those
are usually noticed within days. You get the version from last week, and pip doesn't know there's a newer
one.

"Held" means that a person can say yes, with `slopguard allow`.

## Not knowing isn't a yes

If PyPI doesn't answer, the answer to pip is an error. The lists of popular packages and of malware are
kept on disk, and an old copy is used if they can't be fetched. With no copy at all, it won't start.

## Finding names that are one letter away

Comparing a name with 5,000 popular ones, letter by letter, would be slow. There's a neat way around it.
If two names are one edit apart, you can always make them equal by removing at most one letter from each.
So every popular name goes into a table under each form it has with one letter missing. To look up a
name, remove each of its letters in turn and see what's in the table. Then check the few that match.

The tests compare this with trying every possible edit.

## Is looking alike worth checking?

Only a little. Of 1,816 names used by real malware on PyPI, it catches 106, and the
others don't look like anything popular. It stays because it hardly ever gets in the way (6 of 1,000
random projects) and because it gives a good "did you mean".

## The models

`bench/ask_models.py` asks open models which packages they'd install for 122 different jobs, five times
each. They run on your own computer. A name counts as made up if it isn't in PyPI's full list.

The names themselves aren't in this repository. A list of packages that models invent and nobody has
registered is exactly what an attacker would like to have.

## Reading

- [We Have a Package for You!](https://arxiv.org/abs/2406.10279), Spracklen and others, 2024. The big
  study of invented package names, with 16 models.
- [PEP 503](https://peps.python.org/pep-0503/) and [PEP 691](https://peps.python.org/pep-0691/), which say
  how pip talks to an index
- [PEP 700](https://peps.python.org/pep-0700/), which added upload times
- [Datadog's list of malicious packages](https://github.com/DataDog/malicious-software-packages-dataset)
