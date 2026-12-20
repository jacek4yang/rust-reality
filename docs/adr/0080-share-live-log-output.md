# ADR 0080: Share one live log writer across runtime generations

Status: Accepted

## Context

Long-lived connections keep the generation that admitted them. Handoff UDP
listeners can live for the entire process. With a log writer per generation,
these producers can keep writing to a retired sink, mix encodings after a
format change or rotate the same path with different byte counts.

## Decision

Each running server shares one writer among its generations, listeners and
connection tasks. Configure it at the end of candidate compilation after
validation and fallible resource preparation. Serialize a change with whole
records and file rotation. If the replacement fails to open, keep the
previous writer and reject the reload.

Filter before acquiring the writer lock and check again after acquisition.
The same typed events feed both the text summaries and the JSON records.
Machine consumers use JSON. Text formatting uses fixed failure categories
and escapes operator-provided labels.

## Consequences

New log settings apply to existing sessions without changing their routing,
authentication or admission state. A change affects subsequent writes and
leaves retained records in their original encoding. File operations remain
synchronous, so slow storage can delay other enabled writes. Disabled debug
observations do not wait on the writer.
