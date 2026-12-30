# Contributing to CyberThreatHunting

Thanks for helping out! This is a volunteer project, and contributions from threat hunters are welcome. By taking part, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

| You want to... | Do this |
| --- | --- |
| Suggest a tool, article or other resource | [Open a pull request](#suggesting-a-resource) |
| Add or improve a hunt | [Open a pull request](#adding-a-hunt) |
| Add or fix a script | [Open a pull request](#adding-or-fixing-a-script) |
| Report a bug or a dead link | [Open an issue](#reporting-a-problem) |

## Suggesting a resource

Resources are the links listed in the [README](README.md). Please suggest them with a pull request, not an issue.

A resource should:

- **Be about threat hunting.** It should help people hunt for threats, or collect and analyze the data they need to do so. General-purpose developer, IT or office tools are out of scope, even if a hunter might occasionally use them.
- **Add something new.** Check that the list doesn't already cover it.
- **Be usable for free.** Paid products are fine only if the free version is useful on its own. Articles must be readable without paying or signing up.
- **Be established.** Tools should have documentation and signs of real use or active maintenance.
- **Be clear about data handling.** If a tool processes logs, captures or other sensitive data, it should be possible to verify where that data goes, for example through source code or documentation.

In your pull request:

- Suggest one resource per pull request.
- Add it to the end of the section that fits best, in this format:

  ```markdown
  - [Name](https://example.com) - What it does, in one short sentence
  ```

- Link directly to the resource, without tracking, referral or shortened URLs.
- Explain how it helps threat hunters, and whether you have used it yourself.
- Say so if you are affiliated with it. Suggesting your own work is fine, but it has to meet the same criteria.

### Promotional and automated submissions

Bulk, automated or purely promotional submissions will be closed without review, and repeat offenders may be blocked. This includes sending the same suggestion to many repositories.

Using AI tools to help prepare a contribution is fine, as long as a person has checked it and can answer questions about it.

## Adding a hunt

Hunts are Markdown files in the [hunts](hunts) folder. Use a short, descriptive file name, such as `suspicious_command_shells.md`, and this structure:

```markdown
# Title of the Hunt

**Purpose**: What the hunt is looking for

**Data Required**: Logs or other data needed

**Collection Considerations**: Anything to know about collecting the data

**Analysis Techniques**: For example, string matching or stack counting

**Description**

How to run the hunt, what suspicious results look like, and common false positives.

**More Info**

* [Reference](https://example.com)
```

Credit the original author if the hunt is based on someone else's work, and remove any sensitive data from examples.

## Adding or fixing a script

Scripts are in the [tools](tools) folder.

- Describe the problem and your solution in the pull request, and link the related issue if there is one.
- Explain how you tested the change.
- For a new script, document its purpose and usage in [tools/README.md](tools/README.md), with an example.
- Add any new dependencies to [tools/requirements.txt](tools/requirements.txt).
- Do not include live malware, credentials, or data from real environments that you don't have permission to share.

Changes that only affect whitespace or formatting are generally not accepted.

## Reporting a problem

[Search the existing issues](https://github.com/A3sal0n/CyberThreatHunting/issues) first. If the problem hasn't been reported, [open a new issue](https://github.com/A3sal0n/CyberThreatHunting/issues/new).

- **For a bug in a script**, include the command you ran, what you expected, what happened instead, the full error message, and your operating system and Python version. Remove any sensitive data first.
- **For a dead link**, include the link and, if you know one, a working replacement.

## Review and license

Contributions are reviewed as time allows, and the maintainer decides what fits the project. Meeting these criteria doesn't guarantee that a contribution will be accepted.

Contributions are licensed under the project's [GPL-3.0 license](LICENSE).
