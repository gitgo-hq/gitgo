export const db = {
  insert(table: string, row: object) {
    return { table, row };
  },
};
