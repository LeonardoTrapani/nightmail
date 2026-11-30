import { Agentation } from 'agentation'

export default function DevAnnotations() {
  return <>
    {/* Lifted above the support chat's launcher, which owns the page's bottom-right corner. */}
    <style>{`[data-agentation-root], [data-agentation-root] * { font-family: var(--font-body) !important; } .nightmail-dev-annotations { bottom: var(--help-clear) !important; }`}</style>
    <Agentation endpoint="http://127.0.0.1:4747" className="nightmail-dev-annotations" />
  </>
}
