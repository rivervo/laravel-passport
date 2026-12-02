use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_refresh_tokens", |table| {
            table.char("id").length(80).primary();
            table.char("access_token_id").length(80).index();
            table.boolean("revoked");
            table.date_time("expires_at").nullable();
        })
        .await
}
