# Agent file

## Write from the reader's state

- Everything you write here outlives the context that produced it. The reader gets only what their artifact carries:
  - A comment's reader sees the file at one commit.
  - A commit message's reader sees the commit and its parent, so the change itself is visible but nothing else is.
- Neither reader has the conversation, the review thread, or the session that produced the text.
- Reference only what your reader can see. If a referent lives anywhere else, restate it or drop it.
- An example must exhibit its pattern within its own text, not point at an instance the reader cannot see.

The rules below are applications of this one.

## Writing for human readers

- People scan comments, commit messages, and docs. Ask first: "is this important enough to slow every future reader down?"
- If it is, shape it to be scanned:
  - Put the conclusion in the first few words.
  - Put one idea on each line.
  - Put each fact on or beside the line it governs.
- Serialize your conclusions, not your reasoning. The full chain belongs in the commit message.
- State the important thing directly, once. If two sentences partly restate each other, find the underlying fact and name it. For example, "entries are refreshed by builds" plus a "but skip failed builds" caveat collapse into "successful builds refresh every entry".
- Make the connections between sentences explicit. Each one left implicit is work pushed onto the reader.
- Chase the direct statement, not brevity. Concision follows.

## Code comments

- Comments justify the current state of the code; commit messages justify the change.
- Write for a reader who has only ever seen this version of the file. The comment should read the same whether the line was written today or ten years ago.
- Never reference a value or approach that exists only in the version you replaced ("3d, not 7d", "no longer uses X").
- Mention an alternative only when it is still live: the default a maintainer would otherwise reach for, or sibling code elsewhere in the file. Name it explicitly rather than leaving a bare "not X".

## Commit messages

- Commit subjects use `<type>: <area>: <subsystem>: <imperative summary>`, for example `fix: miniupnpd: pcp: reject malformed MAP options`.
  - `<type>`: `fix`, `feat`, `docs`, `test`, `ci`, `build` or `refactor`.
  - `<area>`: the top directory, for example `miniupnpd`, `miniupnpc` or `minissdpd`.
  - `<subsystem>`: the part of the area, for example `pcp`, `upnp` or `tests`. Leave it out when the change covers the whole area.
- Follow the 50/72 rule as best effort. Clarity wins over the character limits.
- Be succinct.
- The subject covers everything the commit does. When no honest subject can, split the commit.
- The body adds the why. It never restates the subject or the diff.
- The body never tells the process that produced the change: "I missed a callsite" is journey; "two callsites still assumed the old semantics" is the fact.
- A subject alone is fine when the why is evident from the diff.

## Pushing and pull requests

- Do not push, and do not open a pull request, until a human has reviewed the changes and explicitly vouched for them.
- Commit locally and report instead.
- An approval covers only the push it was given for, not later changes.
