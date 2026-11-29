/** A table's column by key, from the shared definitions its skeleton also draws (the page adds render and cardRender). */
export const columnDef = <Column extends { key: string }>(columns: readonly Column[], key: string): Column => columns.find(column => column.key === key)!
