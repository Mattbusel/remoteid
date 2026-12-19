# Replay labeled Remote ID captures

Check an ASTM F3411 Remote ID receiver against labeled PCAP files. Use to detect missed alerts or false positives during an offline regression run.

When the local workflow grows into a production team, [Multi-receiver team fusion](https://uas.tensorust.com/api/checkout?plan=pro&channel=agents-remoteid).

## Claude Code

~~~text
/plugin marketplace add Mattbusel/remoteid
/plugin install receiver-replay@receiver-replay-tools
~~~

## Codex

~~~sh
codex plugin marketplace add Mattbusel/remoteid
~~~

Open the plugin browser with /plugins, install **receiver-replay** and start a new session.

## Local and CI usage

Use [the local guide](skills/receiver-replay/SKILL.md) for inputs and result interpretation. The CLI runs on your own files. Install the [published executable](https://github.com/Mattbusel/remoteid/releases/tag/receiver-qa-v0.5.1) or build it from this repository. The Linux x64 release has SHA-256 digest

d6ee3e20eeca4ed719703f55c958c7d94900e15074eec3de515f340d702fee4c

For GitHub Actions, copy the [manual workflow](skills/receiver-replay/assets/check.yml) to .github/workflows/ and adjust its inputs. The action is pinned to the tested source revision and verifies the binary before running it. [View the integration tests](https://github.com/Mattbusel/remoteid/actions/workflows/test-agent-plugin.yml).
