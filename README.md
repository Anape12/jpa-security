# 古文暗号化 — jpa-security

DBの暗号文・対応表・鍵を分けて管理する、Java 21の暗号化ライブラリです。`nwproject_docker` へ組み込むための土台として、再利用用JAR、MySQL保存層、鍵の永続化、別プロセスでの復号テストを用意しています。保存層はJDBCです。

## 構成

| モジュール      | 内容                                                     | 成果物                                                      |
| --------------- | -------------------------------------------------------- | ----------------------------------------------------------- |
| `security-core` | 暗号化・JDBC保存・鍵管理。実行時の外部ライブラリ依存なし | `security-core/target/jpa-security-0.1.0-SNAPSHOT.jar`      |
| `security-demo` | H2と架空の顧客情報を使う実行デモ                         | `security-demo/target/jpa-security-demo-0.1.0-SNAPSHOT.jar` |

本体JARにはH2、MySQLドライバー、JUnit、デモ、顧客サンプルを同梱しません。接続先のJDBCドライバーと接続プールは利用側が用意します。以前のルート `target/` にある単一モジュール版の生成物は使わず、上記の成果物を使用してください。

## ビルドとデモ

必要環境はJDK 21、Maven 3.9以降、Node.js 22以降です。この作業環境では `.tools` 内のMavenも使えます。

```powershell
npm ci
.\build.ps1 -Demo
.\build.ps1 -Demo -Records 1000
```

`build.ps1` は整形チェック、通常テスト、両JARの作成を行います。依存キャッシュは `.m2/repository` です。標準Mavenなら次の手順です。

Windows PowerShellでも日本語が文字化けしないよう、スクリプト実行中はコンソール出力と外部コマンドとの文字コードをUTF-8に統一し、終了時（エラー時を含む）に元の設定へ戻します。

```powershell
npm run format:check
mvn verify
java -jar security-demo/target/jpa-security-demo-0.1.0-SNAPSHOT.jar 1000
```

デモはメモリー上のH2・鍵を使い、終了時に消えます。永続化の検証は通常テストおよびMySQL結合テストで行います。

## MySQLでの結合テスト

Dockerを起動し、このフォルダーで実行します。

```powershell
.\integration\test-mysql.ps1
```

専用のComposeプロジェクトと一時MySQLを作成し、終了時に片付けます。既存の `nwproject_docker` のコンテナーやDBには接続しません。既定のローカルポートは13316です。使用中なら `-Port 13317` などを指定できます。

- `security_data` と `security_vault` に別のDML専用ユーザーを使用。
- スキーマ作成時だけ管理ユーザーを使用。通常のライブラリ呼び出しはDDL不要。
- 新しいJavaプロセスを4回起動して、登録、再読込・B/A更新・本文更新、再読込・削除、削除後の確認を実行。
- 権限分離と、MySQLの通常のTEXT上限を超える長文の保存を検証。

`mvn -Pmysql-it verify` でも実行できますが、専用DBと `JPA_MYSQL_HOST_URL`、`JPA_MYSQL_ADMIN_PASSWORD`、`JPA_MYSQL_DATA_PASSWORD`、`JPA_MYSQL_VAULT_PASSWORD` が必要です。設定がないと失敗します。MySQLテストを自動スキップして成功扱いにはしません。

`integration` 内の固定パスワードとTLS無効の接続は、ループバック公開の破棄可能な検証環境専用です。配備用設定ではありません。

## ライブラリとして利用

まず通常のMavenローカルリポジトリーへインストールします。

```powershell
mvn install
```

利用先の `pom.xml` へ追加します。

```xml
<dependency>
  <groupId>dev.kobun</groupId>
  <artifactId>jpa-security</artifactId>
  <version>0.1.0-SNAPSHOT</version>
</dependency>
```

`build.ps1` と同じプロジェクト内キャッシュへ `install` した場合、利用先にも同じ `maven.repo.local` を指定する必要があります。チームでの共有は、今後Mavenリポジトリーへの公開で対応します。

本体の入口は `SecurityService.connect(dataSource, vaultSource, keyManagement)` です。詳細は [組み込み手順](docs/integration.md) を参照してください。

## データと鍵

### 実クラスと保存先の関係

図内のライブラリのクラスは、すべて `dev.kobun.security` パッケージにあります。本文を暗号化する鍵がDEK、そのDEKを暗号化して包む管理用鍵がKEKです。

```mermaid
flowchart TB
    Caller["利用側アプリ<br/>nwproject_docker: BirthdayRepository"]

    subgraph Core["security-core / dev.kobun.security"]
        Service["SecurityService<br/>create / read / update / delete / rotateA / rotateB"]
        Cipher["Gcm<br/>newKey / seal / open"]
        Storage["Stores<br/>JDBCによる保存・取得"]
        Keys["KeyManagement<br/>鍵管理インターフェース"]
        Pkcs12["Pkcs12KeyManagement<br/>PKCS12による鍵の永続化"]
        Memory["InMemoryKeyManagement<br/>デモ・テスト用の鍵管理"]

        Service -->|本文用DEKの生成・本文の暗号化と復号| Cipher
        Service -->|暗号文・対応表の保存と取得| Storage
        Service -->|wrap / unwrap| Keys
        Pkcs12 -.->|implements| Keys
        Memory -.->|implements| Keys
        Pkcs12 -->|DEKの暗号化と復号| Cipher
        Memory -->|DEKの暗号化と復号| Cipher
    end

    Caller -->|connectで接続し、公開用IDで操作| Service
    Storage <-->|tokenで保存・取得| Data[("データDB: payloads<br/>token / nonce / ciphertext")]
    Storage <-->|record_idで保存・取得| Vault[("対応表DB: mappings<br/>record_id / token / key_id<br/>key_nonce / wrapped_key / revision")]
    Pkcs12 <-->|KEKの読込・保存| File["DB外のPKCS12ファイル"]
    Password["利用側が読み込むパスワード"] -->|create / openへ渡す| Pkcs12
```

利用側が2つの `DataSource` と `KeyManagement` の実装を `SecurityService.connect(...)` に渡します。`Stores` はライブラリ内部の非公開クラスで、本文の暗号文と対応表を別々のDB接続で扱います。

`nwproject_docker` では、`BirthdayRuntime` が `Pkcs12KeyManagement.open(...)` で鍵を開き、`BirthdayRepository` が `SecurityService` を呼び出します。本人・管理者の権限確認は `BirthdayPolicy`、監査記録は `AuditLogLogic` が担当し、いずれも利用側のクラスです。ユーザー内部IDを本文に含め、復号後の所有関係の照合も `BirthdayRepository` で行います。

DBの初期化用クラスは `JdbcSchema` です。`SecurityService` はスキーマを自動作成しません。利用側の `nwproject_docker` では、スキーマの適用をFlywayで管理します。

### 登録時の呼び出し

`SecurityService.create(plaintext)` は公開用IDと本文トークンを生成し、本文ごとに新しいDEKを作ります。以下は鍵管理に `Pkcs12KeyManagement` を使う場合の成功時の流れです。

```mermaid
sequenceDiagram
    autonumber
    actor Caller as 利用側アプリ
    participant Service as SecurityService
    participant Cipher as Gcm
    participant Keys as Pkcs12KeyManagement
    participant Storage as Stores

    Caller->>Service: create(plaintext)
    Service->>Service: UUID.randomUUID()でidとtokenを生成
    Service->>Cipher: newKey()
    Cipher-->>Service: 本文用DEK
    Service->>Keys: wrap(DEK, keyContext(id, token))
    Keys->>Cipher: seal(KEK, DEKのバイト列, KEKのIDを含むコンテキスト)
    Cipher-->>Keys: Gcm.Sealed
    Keys-->>Service: KeyManagement.WrappedKey
    Service->>Cipher: seal(DEK, 本文のUTF-8バイト列, dataContext(id, token))
    Cipher-->>Service: Gcm.Sealed
    Service->>Storage: insertPayload(token, payload)
    Note over Storage: データDBのpayloadsへ暗号文を保存
    Service->>Storage: insertMapping(new Stores.Mapping(id, token, wrapped))
    Note over Storage: 対応表DBのmappingsへ暗号化DEKなどを保存
    Service-->>Caller: 公開用IDのid
```

本文の暗号文を先に保存し、その後に対応表を公開します。途中で失敗した場合、参照されない暗号文が残ることはありますが、未保存の本文を指す新しい対応表は公開しません。2つのDBをまたぐ分散トランザクションではありません。

### 取得・復号時の呼び出し

```mermaid
sequenceDiagram
    autonumber
    actor Caller as 利用側アプリ
    participant Service as SecurityService
    participant Storage as Stores
    participant Keys as Pkcs12KeyManagement
    participant Cipher as Gcm

    Caller->>Service: read(id)
    Service->>Storage: mapping(id)
    Storage-->>Service: Stores.Mapping
    Note over Storage,Service: token・KEKのID・暗号化DEK・更新世代
    Service->>Keys: unwrap(mapping.key(), keyContext(id, token))
    Keys->>Cipher: open(KEK, 暗号化DEK, KEKのIDを含むコンテキスト)
    Cipher-->>Keys: DEKのバイト列
    Keys-->>Service: 復号したDEK
    Service->>Storage: payload(token)
    Storage-->>Service: Gcm.Sealed
    Service->>Cipher: open(DEK, 暗号文, dataContext(id, token))
    Cipher-->>Service: 本文のUTF-8バイト列
    Service-->>Caller: 復号した本文のString
```

`Gcm.open(...)` は鍵・暗号文・コンテキストを検証し、一致しなければ `SecurityException` で拒否します。公開用IDは対応表を引く識別子で、利用者の閲覧権限は利用側アプリが確認します。

本文ごとにAES-256のDEKを生成し、KEKで包みます。本文とDEKの暗号化はAES-GCM（96ビットのランダムnonce、128ビット認証タグ）です。公開用ID・トークン・用途・形式バージョンを追加認証データに結び付け、入れ替えを検知します。DEKの包みにはKEKのIDも結び付けます。

| 鍵管理実装              | 用途                                                       |
| ----------------------- | ---------------------------------------------------------- |
| `InMemoryKeyManagement` | デモ・テスト用。再起動すると失われる                       |
| `Pkcs12KeyManagement`   | ローカル開発用。パスワードで保護したPKCS12ファイルに永続化 |
| 外部KMS                 | 今後 `KeyManagement` の実装を追加する接続先                |

鍵ファイルの作成と読み込みは別APIです。既存ファイルの上書き、誤ったパスワード、破損、ファイル欠落で鍵を自動生成しません。鍵更新は一時ファイルへ保存してから原子的に置換し、同じファイルを複数プロセスで同時に開くことは拒否します。鍵ファイルとパスワードはDBとは別に管理・バックアップしてください。

## 登録・更新・削除とA/B

| 操作      | 動作                                                 |
| --------- | ---------------------------------------------------- |
| `create`  | 本文を登録し、公開用IDを返す                         |
| `read`    | 公開用IDで本文を取得                                 |
| `update`  | 公開用IDを維持し、別トークン・別DEKで本文を再保存    |
| `delete`  | 現行の対応表を削除して通常取得をできなくする         |
| `rotateA` | 全現行レコードのトークン・DEK・暗号文を更新          |
| `rotateB` | KEKを新規生成し、DEKを包み直す。本文とトークンは維持 |

更新は新しい本文を先に保存し、対応表をトランザクションで切り替えます。更新世代を確認し、古い状態からの更新・削除は `SQLTransactionRollbackException` で拒否します。A/Bの対応表切り替えは全行を1トランザクションで行います。

進行中の読込を壊さないため、更新前・削除後の暗号文はすぐには消しません。`delete` は完全消去ではありません。参照されない暗号文の回収、分散トランザクション、結果不明のコミットの照会、バッチ再開、バックアップの世代管理は今後の実装対象です。

通常の登録・更新は世代で競合を検知できますが、鍵更新・旧鍵廃止は現段階では書込停止中の管理操作として扱います。特に旧鍵廃止には、進行中の処理とバックアップで鍵が不要であることの確認が必要です。

## 架空の顧客サンプル

```text
氏名：山田太郎
年齢：30
住所：東京都中央区
電話番号：123-4567-8901
クレジットカード：1234-5678-9012
セキュリティコード：123
```

テストとデモの各resources内 `demo/customer-profile.txt` に配置しています。6項目全体の復号一致、両DBダンプへの平文混入、同じ内容のランダム化を検証します。カードの実在性や決済処理は検証しません。実運用では、認可後のセキュリティコード保存は暗号化していても禁止されています（[PCI SSC](https://www.pcisecuritystandards.org/faqs/1319/)）。

## 自動整形とCI

```powershell
npm run format
npm run format:check
```

Java・XML・JSON・Markdown・YAMLが対象です。Javaは4スペース、その他は2スペース、改行LF、行幅の目安100文字。PowerShell・SQLはPrettierの対象外です。生成物・依存キャッシュ・鍵ファイルは除外します。VS CodeはPrettier拡張を入れると保存時にも整形します。

GitHub Actionsは整形・通常テストに加え、専用MySQLを使う結合テストも実行します。

## 適用範囲と次の段階

データDBのダンプだけで本文を読めないようにする土台です。稼働中のアプリ侵害、鍵と対応する過去DBの同時漏えい、削除・巻き戻し・サービス妨害を防ぐものではありません。後日の鍵更新で、既に盗まれたコピーを無効にはできません。

PKCS12はローカル開発用の永続化です。運用向けの外部KMS、ユーザーごとの認可、監査、移行・復旧手順の完成は次段階です。MySQLテストでは同一サーバー内の別DB・別ユーザーによる権限分離を確認し、別ホストへの配置にも対応する入口を用意しています。

`nwproject_docker` 側には、生年月日を対象に保存・取得・更新、権限確認、既存データの移行、専用DBでの再起動・バックアップ復元の検証手順を実装しました。利用先の `docs/birthday-encryption.md` に適用手順があります。稼働中のDBへの適用と本番配備は、別の運用作業です。

参考: [Java KeyStore](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/KeyStore.html)、[MySQLの接続プール](https://dev.mysql.com/doc/connector-j/en/connector-j-usagenotes-j2ee-concepts-connection-pooling.html)。
