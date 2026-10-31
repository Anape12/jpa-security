# nwproject_dockerへの組み込み準備

`nwproject_docker` 側に、生年月日の登録・表示・更新・移行の接続コードを実装しました。具体的な適用手順は、利用先の `docs/birthday-encryption.md` を参照してください。稼働DBへのマイグレーションや本番配備は自動では行っていません。

以下はライブラリの汎用的な接続仕様です。利用側では `BirthdayRuntime` が接続プールと鍵のライフサイクルを管理し、`BirthdayRepository` が最新のユーザー権限の確認、認証された本文内の内部ID照合、平文の除去、監査を担当します。

## 1. 本体JAR

ルートで `mvn install` を実行し、利用側に以下を追加します。デモ用JARはWARへ入れません。

```xml
<dependency>
  <groupId>dev.kobun</groupId>
  <artifactId>jpa-security</artifactId>
  <version>0.1.0-SNAPSHOT</version>
</dependency>
```

Java 21が必要です。MySQL Connector/Jは利用側にあるものを使います。本体にはServlet、Spring、JPA、H2、コネクションプールへの依存はありません。

## 2. DBの準備

DDLは本体JAR内と `security-core/src/main/resources/db/mysql` にあります。

- `001-data.sql`: データ用DBへ適用。
- `001-vault.sql`: 対応表用DBへ適用。

既存のFlywayへ取り込む際は、その環境の未使用のバージョン番号を割り当ててください。対応表DBには別の接続先・資格情報・マイグレーション設定を用意します。業務用接続にはデータDBだけ、対応表用接続には対応表DBだけの必要なDML権限を与えます。

`JdbcSchema.initialize(dataSource, vaultSource)` は開発・検証時に明示的にスキーマを作る補助APIです。既存スキーマを更新するマイグレーション機能ではありません。通常の `SecurityService.connect` はテーブル作成を行いません。

以前の試作はインメモリーDBのみでした。仮に旧形式の永続テーブルを独自に作成している場合は、対応表へ `revision BIGINT NOT NULL DEFAULT 0` を追加するなど、差分を確認してから適用します。`CREATE TABLE IF NOT EXISTS` では列追加は行われません。

## 3. ローカルの鍵管理

初回の管理操作としてだけ、次を実行します。`password` はコードに埋め込まず、秘密情報の供給元から渡します。

```java
try (var keys = Pkcs12KeyManagement.create(keyFile, password)) {
  // 初期鍵を保存。ファイルが既に存在すれば失敗する。
}
```

アプリ起動時には必ず `open` を使います。

```java
var keys = Pkcs12KeyManagement.open(keyFile, password);
```

鍵管理オブジェクトはアプリで1個を共有し、終了時に閉じます。呼び出し元のパスワード配列も不要になったら消去します。鍵ファイルのパスとパスワードはGit・イメージ・DBに入れず、ファイルの読書き権限を実行ユーザーに限定します。`.p12`、`.p12.lock`、`.local/` はGitの対象外です。

更新に原子的なファイル置換を使うため、対応するローカルファイルシステムが必要です。同じ鍵ファイルを複数プロセスで共有する運用は対象外です。複数インスタンスでの運用には外部KMSプロバイダーを追加します。

DBのバックアップだけでは復旧できません。対応する鍵ファイル・パスワードの復旧も必要です。旧鍵は現行DBで未使用でも、バックアップの復元に必要な場合があります。

## 4. 呼び出し

2つの `javax.sql.DataSource` を利用側で構築します。TomcatのJNDIや接続プールから取得できます。通常は操作またはジョブ単位でサービスを開き、必ず閉じます。

```java
// 認可は業務側で確認済みであること。
try (var security = SecurityService.connect(dataSource, vaultSource, keys)) {
  String secretId = security.create("1996-04-12");
  String birthday = security.read(secretId);
  security.update(secretId, "1996-04-13");
  security.delete(secretId);
}
```

サービスは2本の独立したauto-commit接続を所有し、close時に閉じます。プールなら接続が返却されます。既存の業務トランザクションで使っているConnectionを流用しません。DataSourceと鍵管理オブジェクト自体はサービスから閉じません。

公開用IDはこのライブラリが生成する不変のUUIDです。利用側の `users_info.birthday_secret_id` にその参照を持たせ、利用者の権限を確認してから生年月日を取得します。利用側は認証された本文内に用途と不変のユーザー内部IDを格納し、復号後に所有関係を照合します。汎用ライブラリ自体はユーザー認可を行いません。

`users_info` への参照保存と暗号化DBへの登録は単一トランザクションになりません。利用側では暗号化・復号確認の後に業務DBの参照を更新し、同じ業務トランザクション内で平文をNULLにします。移行は1行ごとにコミットし、再実行時は未移行行だけを選択します。失敗時には参照されない暗号文が残る場合があります。不要行回収は未実装です。

## 5. エラー・更新操作

- 不明な公開用ID: `NoSuchElementException`。
- 認証タグ不一致・利用できない鍵: `SecurityException`。
- DB障害: `SQLException`。
- 同じ行への競合: `SQLTransactionRollbackException`。業務側で状態を再取得して判断。

鍵・DBにアクセスできない場合は業務エラーとし、平文保存へ自動切り替えしません。例外・ログ・監査へ本文、DEK、KEK、パスワードを出しません。`inspect()` は検証用で、一般利用者へ公開しません。

A/B更新と旧鍵廃止は書込停止中に実行してください。現段階では更新全体をメモリーへ読み込みます。大量データの分割処理と再開、鍵更新と通常書込の協調制御は未実装です。更新世代はDB同士の分散トランザクションや、古いバックアップへの巻き戻し検知の代わりにはなりません。

本文の更新・A方式・削除の後も、参照されない暗号文が残ります。読み出し中の処理を保護するための設計であり、不要行回収と保管期限の実装は次段階です。
