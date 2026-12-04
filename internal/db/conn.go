package db

import (
	"context"

	"github.com/doug-martin/goqu/v9"
)

// Conn is the part of the SQL driver the entities may use: it builds parameterised queries and runs transactions, and nothing else.
type Conn struct {
	b  builder
	db *goqu.Database // Nil on a Conn that is already inside a transaction.
}

// Tx is a transaction: its statements all happen or none do.
type Tx struct {
	*Conn

	tx *goqu.TxDatabase // Nil when joined to an outer transaction.
}

// builder is what goqu's Database and its transactions share, so entities run the same way in either.
type builder interface {
	From(from ...any) *goqu.SelectDataset
	Insert(table any) *goqu.InsertDataset
	Update(table any) *goqu.UpdateDataset
	Delete(table any) *goqu.DeleteDataset
}

// Select starts a query reading from table.
func (c *Conn) Select(table string) *goqu.SelectDataset {
	return c.b.From(table).Prepared(true)
}

// Insert starts a statement adding rows to table.
func (c *Conn) Insert(table string) *goqu.InsertDataset {
	return c.b.Insert(table).Prepared(true)
}

// Update starts a statement changing rows of table.
func (c *Conn) Update(table string) *goqu.UpdateDataset {
	return c.b.Update(table).Prepared(true)
}

// Delete starts a statement removing rows from table.
func (c *Conn) Delete(table string) *goqu.DeleteDataset {
	return c.b.Delete(table).Prepared(true)
}

// Begin starts a transaction; inside one already, it joins that one and its Commit and Rollback do nothing.
func (c *Conn) Begin(ctx context.Context) (*Tx, error) {
	if c.db == nil {
		return &Tx{Conn: c}, nil
	}

	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}

	return &Tx{Conn: &Conn{b: tx}, tx: tx}, nil
}

// Commit makes the statements permanent.
func (t *Tx) Commit() error {
	if t.tx == nil {
		return nil
	}

	return t.tx.Commit()
}

// Rollback undoes the statements, and does nothing after a Commit.
func (t *Tx) Rollback() error {
	if t.tx == nil {
		return nil
	}

	return t.tx.Rollback()
}
