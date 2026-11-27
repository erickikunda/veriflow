<!-- veriflow:pr-scan:github.com/octo/app#7 -->
### VeriFlow PR scan: completed with coverage gaps

> Candidates and unverified model assessments; not a security verdict. Zero candidates does not mean that the change is safe.

**Head** `aaaaaaaaaaaa` · **CWEs** CWE\-89 · **Unsupported** none · **Run** `run-1`

| CWE | Location | Origin | Relevance | Model assessment (unverified) | Confidence (model-reported, not calibrated) | Gate |
|---|---|---|---|---|---|---|
| CWE\-89 | [src/File1.java:11](https://github.com/octo/app/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/src/File1.java#L11) | joern | in\_diff | needs\_review | medium | passed |
| CWE\-89 | [src/File2.java:12](https://github.com/octo/app/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/src/File2.java#L12) | joern | in\_diff | likely\_false\_positive | medium | passed |
| CWE\-89 | [src/File3.java:13](https://github.com/octo/app/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/src/File3.java#L13) | joern | in\_diff | abstained (evidence gate) | — | rejected |

<details><summary>CWE\-89 at src/File1.java:11</summary>

**Model explanation (unverified):** Explanation 1

**Counterevidence (unverified):** —

**Cited evidence:** E1

</details>
<details><summary>CWE\-89 at src/File2.java:12</summary>

**Model explanation (unverified):** Explanation 2

**Counterevidence (unverified):** —

**Cited evidence:** E1

</details>
<details><summary>CWE\-89 at src/File3.java:13</summary>

The evidence gate did not accept the model's citations, so its text is not shown. The full result keeps it for an operator.

</details>

- **Not triaged:** duplicate 1, outside\_diff 1
- **Coverage gaps:** unsupported\_cwe 1
- **Model use:** 0 discovery and 5 triage calls, 0 cache hits, 0 input and 0 output tokens.