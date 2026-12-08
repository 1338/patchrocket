use std::cell::RefCell;

use postgres::types::{ToSql as PgParam, Type};
use rusqlite::{
    ToSql,
    types::{FromSql, Value, ValueRef},
};

pub(crate) type Error = Box<dyn std::error::Error + Send + Sync>;
pub(crate) type Result<T> = std::result::Result<T, Error>;

pub(crate) enum Connection<'a> {
    Sqlite(&'a rusqlite::Connection),
    Postgres(Box<RefCell<postgres::Client>>),
    BorrowedPostgres(RefCell<&'a mut dyn PostgresRead>),
}

pub(crate) enum Row<'a> {
    Sqlite(&'a rusqlite::Row<'a>),
    Postgres(&'a postgres::Row),
}

impl Row<'_> {
    pub(crate) fn get<I: rusqlite::RowIndex + Into<usize>, T: FromSql>(
        &self,
        index: I,
    ) -> Result<T> {
        match self {
            Self::Sqlite(row) => Ok(row.get(index)?),
            Self::Postgres(row) => {
                let index = index.into();
                let value = postgres_value(row, index)?;
                let reference = ValueRef::from(&value);
                T::column_result(reference).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        index,
                        reference.data_type(),
                        Box::new(error),
                    )
                    .into()
                })
            }
        }
    }
}

fn postgres_value(row: &postgres::Row, index: usize) -> Result<Value> {
    let kind = row
        .columns()
        .get(index)
        .ok_or("Query result column is missing.")?
        .type_();
    Ok(match *kind {
        Type::INT2 => row
            .try_get::<_, Option<i16>>(index)?
            .map(|value| Value::Integer(value.into())),
        Type::INT4 => row
            .try_get::<_, Option<i32>>(index)?
            .map(|value| Value::Integer(value.into())),
        Type::INT8 => row.try_get::<_, Option<i64>>(index)?.map(Value::Integer),
        Type::BOOL => row
            .try_get::<_, Option<bool>>(index)?
            .map(|value| Value::Integer(value.into())),
        Type::TEXT | Type::VARCHAR | Type::BPCHAR => {
            row.try_get::<_, Option<String>>(index)?.map(Value::Text)
        }
        _ => return Err("Unsupported PostgreSQL result column type.".into()),
    }
    .unwrap_or(Value::Null))
}

impl Row<'_> {
    pub(crate) fn object(&self) -> Result<serde_json::Value> {
        use serde_json::{Value as Json, json};
        let mut object = serde_json::Map::new();
        match self {
            Self::Sqlite(row) => {
                let statement = row.as_ref();
                for index in 0..statement.column_count() {
                    let value = match row.get_ref(index)? {
                        ValueRef::Null => Json::Null,
                        ValueRef::Text(value) => json!(String::from_utf8_lossy(value)),
                        ValueRef::Integer(value) => json!(value),
                        ValueRef::Real(value) => json!(value),
                        ValueRef::Blob(_) => return Err("Unexpected binary query result.".into()),
                    };
                    object.insert(statement.column_name(index)?.into(), value);
                }
            }
            Self::Postgres(row) => {
                for (index, column) in row.columns().iter().enumerate() {
                    let value = match postgres_value(row, index)? {
                        Value::Text(value) => json!(value),
                        Value::Integer(value) => json!(value),
                        Value::Real(value) => json!(value),
                        Value::Null => Json::Null,
                        Value::Blob(_) => return Err("Unexpected binary query result.".into()),
                    };
                    object.insert(column.name().into(), value);
                }
            }
        }
        Ok(Json::Object(object))
    }
}

impl<'a> Connection<'a> {
    pub(crate) fn borrowed_generic(db: &'a mut impl postgres::GenericClient) -> Self {
        Self::BorrowedPostgres(RefCell::new(db))
    }

    pub(crate) fn borrowed_postgres(db: &'a mut postgres::Client) -> Self {
        Self::BorrowedPostgres(RefCell::new(db))
    }

    pub(crate) fn borrowed_transaction(tx: &'a mut postgres::Transaction<'_>) -> Self {
        Self::BorrowedPostgres(RefCell::new(tx))
    }

    pub(crate) fn json_array_rows(&self, column: &str, path: Option<&str>) -> String {
        match self {
            Self::Sqlite(_) => match path {
                Some(path) => format!(
                    "json_each(CASE WHEN json_type({column}, '$.{path}') = 'array'
                    THEN json_extract({column}, '$.{path}') ELSE '[]' END)"
                ),
                None => format!("json_each({column})"),
            },
            _ => {
                let value = match path {
                    Some(path) => format!(
                        "(CAST({column} AS jsonb)#>'{{{}}}')",
                        path.replace('.', ",")
                    ),
                    None => format!("CAST({column} AS jsonb)"),
                };
                format!("(SELECT elem #>> '{{}}' AS value, CASE jsonb_typeof(elem) WHEN 'string' THEN 'text' ELSE jsonb_typeof(elem) END AS type
                    FROM (VALUES ({value})) AS encoded(doc), LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(doc)='array' THEN doc ELSE '[]'::jsonb END) AS e(elem))")
            }
        }
    }

    pub(crate) fn postgres(dsn: &str) -> Result<Self> {
        let mut client = super::postgresql::connect(dsn)?;
        client
            .batch_execute("SET default_transaction_read_only=on; SET statement_timeout='15s'")?;
        Ok(Self::Postgres(Box::new(RefCell::new(client))))
    }

    pub(crate) fn json_text(&self, column: &str, path: &[&str]) -> String {
        match self {
            Self::Sqlite(_) => format!("json_extract({column}, '$.{}')", path.join(".")),
            Self::Postgres(_) | Self::BorrowedPostgres(_) => {
                format!("(CAST({column} AS json)#>>'{{{}}}')", path.join(","))
            }
        }
    }

    pub(crate) fn query<T>(
        &self,
        sql: &str,
        values: &[&dyn ToSql],
        mut read: impl FnMut(&Row<'_>) -> Result<T>,
    ) -> Result<Vec<T>> {
        match self {
            Self::Sqlite(db) => {
                let mut statement = db.prepare(sql)?;
                let mut rows = statement.query(values)?;
                let mut result = Vec::new();
                while let Some(row) = rows.next()? {
                    result.push(read(&Row::Sqlite(row))?);
                }
                Ok(result)
            }
            Self::Postgres(db) => postgres_query(&mut *db.borrow_mut(), sql, values, read),
            Self::BorrowedPostgres(db) => postgres_query(&mut **db.borrow_mut(), sql, values, read),
        }
    }

    pub(crate) fn one<T>(
        &self,
        sql: &str,
        parameters: &[&dyn ToSql],
        read: impl FnMut(&Row<'_>) -> Result<T>,
    ) -> Result<Option<T>> {
        Ok(self.query(sql, parameters, read)?.into_iter().next())
    }
}

pub(crate) trait PostgresRead {
    fn read_rows(
        &mut self,
        sql: &str,
        types: &[Type],
        values: &[&(dyn PgParam + Sync)],
    ) -> std::result::Result<Vec<postgres::Row>, postgres::Error>;
}

impl<T: postgres::GenericClient> PostgresRead for T {
    fn read_rows(
        &mut self,
        sql: &str,
        types: &[Type],
        values: &[&(dyn PgParam + Sync)],
    ) -> std::result::Result<Vec<postgres::Row>, postgres::Error> {
        let statement = self.prepare_typed(sql, types)?;
        self.query(&statement, values)
    }
}

fn postgres_query<T>(
    client: &mut dyn PostgresRead,
    sql: &str,
    values: &[&dyn ToSql],
    mut read: impl FnMut(&Row<'_>) -> Result<T>,
) -> Result<Vec<T>> {
    let parameters = values
        .iter()
        .map(|value| {
            use rusqlite::types::ToSqlOutput;
            let value = value.to_sql()?;
            match value {
                ToSqlOutput::Borrowed(value) => Ok(Value::from(value)),
                ToSqlOutput::Owned(value) => Ok(value),
                _ => Err("Unsupported parameter type.".into()),
            }
        })
        .collect::<Result<Vec<_>>>()?;
    let null_text: Option<String> = None;
    let parameters = parameters
        .iter()
        .map(|value| {
            let parameter: (&(dyn PgParam + Sync), Type) = match value {
                Value::Text(value) => (value, Type::TEXT),
                Value::Integer(value) => (value, Type::INT8),
                Value::Null => (&null_text, Type::TEXT),
                _ => return Err("Unsupported PostgreSQL query parameter.".into()),
            };
            Ok(parameter)
        })
        .collect::<Result<Vec<_>>>()?;
    let (bound, types): (Vec<_>, Vec<_>) = parameters.into_iter().unzip();
    let sql = postgres_sql(sql);
    client
        .read_rows(&sql, &types, &bound)?
        .iter()
        .map(|row| read(&Row::Postgres(row)))
        .collect()
}

// Translate the shared inventory queries' JSON paths and numbered or anonymous parameters.
fn postgres_sql(sql: &str) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(sql.len());
    let mut rest = sql;
    let mut parameter = 0;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("unixepoch()") {
            output.push_str("CAST(FLOOR(EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)) AS BIGINT)");
            rest = after;
            continue;
        }
        if let Some(function) = rest.strip_prefix("json_extract(")
            && let Some((column, path)) = function.split_once(", '$")
            && column
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._?".contains(&byte))
            && let Some((path, after)) = path.split_once("')")
            && path
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._".contains(&byte))
        {
            let input = if column == "?" {
                parameter += 1;
                format!("${parameter}")
            } else {
                column.into()
            };
            let parts = path.strip_prefix('.').unwrap_or(path).replace('.', ",");
            let _ = write!(output, "(CAST({input} AS json)#>>'{{{parts}}}')");
            rest = after;
            continue;
        }
        let ch = rest.chars().next().expect("SQL input is nonempty");
        rest = &rest[ch.len_utf8()..];
        if ch == '\'' {
            output.push(ch);
            if let Some(end) = rest.find('\'') {
                output.push_str(&rest[..=end]);
                rest = &rest[end + 1..];
                continue;
            }
        } else if ch == '?' {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 {
                output.push('$');
                output.push_str(&rest[..digits]);
                parameter = parameter.max(rest[..digits].parse::<usize>().unwrap_or_default());
                rest = &rest[digits..];
            } else {
                parameter += 1;
                let _ = write!(output, "${parameter}");
            }
            continue;
        } else {
            output.push(ch);
        }
    }
    output
}
