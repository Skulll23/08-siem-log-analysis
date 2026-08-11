# Architecture

Format adapters convert records into one evidence schema while retaining raw input. Rules are local YAML data with simple reviewable operators. Threshold rules group matching events and validate count/window; output fingerprints bind rule, host and group. Existing alerts accumulate bounded event IDs/counts. SQL storage and API/UI are private to this repository. Batch correlation is deterministic and testable; future workers would maintain state across batches.

