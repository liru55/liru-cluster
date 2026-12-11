//! ノード上のボリューム実体の管理（フェーズ3）。
//!
//! 実体の形（DESIGN.md 第5節、PHASE1.md の暗号化節）：
//! - 実体はファイルバックの LUKS2 ボリューム＋ext4。
//!   `<volumes_dir>/.backing/<名前>.luks` が実体ファイルで、
//!   開いている間だけ `/dev/mapper/liru-<名前>` を経て
//!   `<volumes_dir>/<名前>` にマウントされて見える。
//!   LUKS を選んだ理由：ローカルの単一ノードボリュームは、コンテナへ
//!   そのまま bind マウントできる透過性が要る（PHASE1.md の候補比較で
//!   LUKS の向く対象が「ノードのローカルボリューム置き場」）。
//!   配布される実体（シャード、Wasabi バックアップ）のチャンク暗号化とは
//!   対象が別で、鍵管理の約束（鍵はコントローラだけが持つ）は共通。
//! - データ鍵はコントローラから mTLS 越しに操作のたびに受け取る。
//!   エージェントは鍵をディスクへ保存しない。LUKS を開く瞬間だけ
//!   標準入力で cryptsetup へ渡す（PHASE1.md「鍵の置き場」）。
//! - 操作は冪等に寄せる（作成＝既にあれば現状を返す、open/close＝
//!   既にその状態なら成功、削除＝無ければ成功）。コントローラの
//!   リトライで二重に作られる事故を防ぐため（docker.rs と同じ方針）。

use anyhow::{anyhow, Context, Result};
use liru_cluster_common::config::AgentConfig;
use liru_cluster_common::types::{
    valid_volume_name, BackupCommitRequest, BackupEntityInfo, TempMountInfo, VolumeCreateOp,
    VolumeInfo,
};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tokio::process::Command;

use crate::docker;

/// LUKS マッパー名の接頭辞（`/dev/mapper/liru-<名前>`）。
const MAPPER_PREFIX: &str = "liru-";

/// ボリューム名から LUKS マッパー名を作る。
fn mapper_name(name: &str) -> String {
    format!("{}{}", MAPPER_PREFIX, name)
}

/// `/dev/mapper/<マッパー>` のパス。
fn mapper_path(name: &str) -> PathBuf {
    PathBuf::from("/dev/mapper").join(mapper_name(name))
}

/// LUKS が開いているか（マッパーデバイスがあるか）。
fn is_open(name: &str) -> bool {
    mapper_path(name).exists()
}

/// 指定パスがマウント中かを `/proc/mounts` で確認する。
pub(crate) fn is_mounted(path: &Path) -> bool {
    mount_options(path).is_some()
}

/// 指定パスのマウントオプション文字列を `/proc/mounts` から取る。
/// マウントされていなければ `None`。
pub(crate) fn mount_options(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string("/proc/mounts").ok()?;
    let target = path.to_string_lossy();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 && fields[1] == target {
            return Some(fields[3].to_string());
        }
    }
    None
}

/// statvfs で（総容量, 空き）を取り、使用量を計算する材料にする。
fn fs_usage(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    let c_path = CString::new(path.to_string_lossy().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    let used_blocks = stat.f_blocks.saturating_sub(stat.f_bfree);
    Some(used_blocks.saturating_mul(stat.f_frsize))
}

/// 外部コマンドを実行し、失敗時は標準エラー出力ごとエラーにする。
///
/// `stdin_data` があれば標準入力へそのまま流す（cryptsetup の
/// パスフレーズ受け渡し用。鍵素材を引数やファイルに残さないため）。
async fn run_cmd(program: &str, args: &[&str], stdin_data: Option<&[u8]>) -> Result<String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(std::process::Stdio::piped());
    } else {
        cmd.stdin(std::process::Stdio::null());
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("コマンドを起動できません: {}", program))?;
    if let Some(data) = stdin_data {
        use tokio::io::AsyncWriteExt;
        let mut stdin = child.stdin.take().expect("stdin を piped にしました");
        stdin.write_all(data).await?;
        stdin.shutdown().await?;
    }
    let output = child.wait_with_output().await?;
    if !output.status.success() {
        return Err(anyhow!(
            "{} が失敗しました ({}): {}",
            program,
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// データ鍵（Base64）から LUKS のパスフレーズ入力（文字列＋改行）を作る。
fn passphrase_input(key_b64: &str) -> Result<Vec<u8>> {
    use base64::Engine as _;
    let data_key = base64::engine::general_purpose::STANDARD
        .decode(key_b64)
        .context("データ鍵の Base64 が不正です")?;
    let mut input = liru_cluster_common::types::volume_key_passphrase(&data_key).into_bytes();
    input.push(b'\n');
    Ok(input)
}

/// 現在の実体状態から `VolumeInfo` を組み立てる。
pub fn volume_info(config: &AgentConfig, name: &str) -> Result<VolumeInfo> {
    let backing = config.volume_backing_path(name);
    let size_bytes = std::fs::metadata(&backing)
        .with_context(|| format!("ボリューム実体がありません: {}", name))?
        .len();
    let mount_path = config.volume_mount_path(name);
    let mounted = is_mounted(&mount_path);
    let usage_bytes = if mounted {
        fs_usage(&mount_path)
    } else {
        None
    };
    let temp_path = config.volume_temp_mount_path(name);
    let temp_mount = mount_options(&temp_path).map(|options| TempMountInfo {
        path: temp_path.to_string_lossy().into_owned(),
        read_only: options.split(',').any(|opt| opt == "ro"),
    });
    Ok(VolumeInfo {
        name: name.to_string(),
        size_bytes,
        usage_bytes,
        entity_state: if mounted { "open" } else { "closed" }.to_string(),
        path: mount_path.to_string_lossy().into_owned(),
        temp_mount,
    })
}

/// このノードにあるボリューム実体の一覧（報告用）。
///
/// 実体ファイル（`.backing/*.luks`）を走査する。走査自体が失敗した場合は
/// 空を返し、報告そのものは失敗させない（collect 側の方針と同じ）。
pub fn list_volumes(config: &AgentConfig) -> Vec<VolumeInfo> {
    let backing_dir = config.volumes_dir().join(".backing");
    let Ok(entries) = std::fs::read_dir(&backing_dir) else {
        return Vec::new();
    };
    let mut volumes = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if let Some(name) = file_name.strip_suffix(".luks") {
            if valid_volume_name(name) {
                if let Ok(info) = volume_info(config, name) {
                    volumes.push(info);
                }
            }
        }
    }
    volumes.sort_by(|a, b| a.name.cmp(&b.name));
    volumes
}

/// ボリュームを作成する（実体ファイル→LUKS 初期化→ext4→マウント）。
///
/// 既に実体がある場合は、開いていなければ渡された鍵で開き、
/// 現在の情報を返す（冪等化）。途中で失敗した場合は、作りかけの
/// マッパーと実体ファイルを片付けてからエラーを返す。
pub async fn create_volume(config: &AgentConfig, op: &VolumeCreateOp) -> Result<VolumeInfo> {
    if !valid_volume_name(&op.name) {
        return Err(anyhow!("ボリューム名が規則に合いません: {}", op.name));
    }
    let key_b64 = op
        .key_b64
        .as_deref()
        .context("暗号化ボリュームにはデータ鍵が必要です")?;
    let backing = config.volume_backing_path(&op.name);
    if backing.exists() {
        // 既存実体は作り直さず、開くところまでを担う（冪等化）。
        return open_volume(config, &op.name, key_b64).await;
    }

    std::fs::create_dir_all(backing.parent().expect("backing には親があります"))
        .context("ボリューム置き場を作れません")?;
    std::fs::create_dir_all(config.volume_mount_path(&op.name))
        .context("マウントポイントを作れません")?;

    let passphrase = passphrase_input(key_b64)?;
    let result = create_entity(config, op, &passphrase).await;
    if let Err(err) = result {
        // 作りかけの後片付け（マッパーを閉じ、実体ファイルを消す）。
        // 片付け自体の失敗は元のエラーに隠さないよう、記録だけに留める。
        let _ = run_cmd("cryptsetup", &["close", &mapper_name(&op.name)], None).await;
        let _ = std::fs::remove_file(&backing);
        return Err(err);
    }
    volume_info(config, &op.name)
}

/// 作成の実処理（fallocate→LUKS 初期化→open→mkfs→mount）。
async fn create_entity(config: &AgentConfig, op: &VolumeCreateOp, passphrase: &[u8]) -> Result<()> {
    let backing = config.volume_backing_path(&op.name);
    let backing_str = backing.to_string_lossy().into_owned();
    run_cmd(
        "fallocate",
        &["-l", &op.size_bytes.to_string(), &backing_str],
        None,
    )
    .await
    .context("実体ファイルの確保に失敗しました")?;
    run_cmd(
        "cryptsetup",
        &["luksFormat", "--batch-mode", "--type", "luks2", &backing_str],
        Some(passphrase),
    )
    .await
    .context("LUKS の初期化に失敗しました")?;
    run_cmd(
        "cryptsetup",
        &["open", &backing_str, &mapper_name(&op.name)],
        Some(passphrase),
    )
    .await
    .context("LUKS を開けませんでした")?;
    let mapper = mapper_path(&op.name);
    run_cmd(
        "mkfs.ext4",
        &["-q", "-m", "0", &mapper.to_string_lossy()],
        None,
    )
    .await
    .context("ext4 の初期化に失敗しました")?;
    let mount_path = config.volume_mount_path(&op.name);
    run_cmd(
        "mount",
        &[&mapper.to_string_lossy(), &mount_path.to_string_lossy()],
        None,
    )
    .await
    .context("ボリュームのマウントに失敗しました")?;
    Ok(())
}

/// ボリュームを開く（LUKS open＋マウント）。既に開いていればそのまま返す。
pub async fn open_volume(config: &AgentConfig, name: &str, key_b64: &str) -> Result<VolumeInfo> {
    if !valid_volume_name(name) {
        return Err(anyhow!("ボリューム名が規則に合いません: {}", name));
    }
    let backing = config.volume_backing_path(name);
    if !backing.exists() {
        return Err(anyhow!("ボリューム実体がありません: {}", name));
    }
    let mount_path = config.volume_mount_path(name);
    if !is_open(name) {
        let passphrase = passphrase_input(key_b64)?;
        run_cmd(
            "cryptsetup",
            &["open", &backing.to_string_lossy(), &mapper_name(name)],
            Some(&passphrase),
        )
        .await
        .context("LUKS を開けませんでした（鍵違いの可能性）")?;
    }
    if !is_mounted(&mount_path) {
        std::fs::create_dir_all(&mount_path).context("マウントポイントを作れません")?;
        let mapper = mapper_path(name);
        run_cmd(
            "mount",
            &[&mapper.to_string_lossy(), &mount_path.to_string_lossy()],
            None,
        )
        .await
        .context("ボリュームのマウントに失敗しました")?;
    }
    volume_info(config, name)
}

/// ボリュームを閉じる（アンマウント＋LUKS close）。閉じていればそのまま返す。
///
/// 一時マウントが残っている場合は先に外すようエラーにする
/// （運用者の作業場所を勝手に消さないため）。
pub async fn close_volume(config: &AgentConfig, name: &str) -> Result<VolumeInfo> {
    if !valid_volume_name(name) {
        return Err(anyhow!("ボリューム名が規則に合いません: {}", name));
    }
    let temp_path = config.volume_temp_mount_path(name);
    if is_mounted(&temp_path) {
        return Err(anyhow!(
            "一時マウント中です。先に unmount してください: {}",
            name
        ));
    }
    let mount_path = config.volume_mount_path(name);
    if is_mounted(&mount_path) {
        run_cmd("umount", &[&mount_path.to_string_lossy()], None)
            .await
            .context("ボリュームのアンマウントに失敗しました（使用中の可能性）")?;
    }
    if is_open(name) {
        run_cmd("cryptsetup", &["close", &mapper_name(name)], None)
            .await
            .context("LUKS を閉じられませんでした")?;
    }
    volume_info(config, name)
}

/// ボリューム名の検証（バックアップ系の共通入口）。
fn validate_name(name: &str) -> Result<()> {
    if !valid_volume_name(name) {
        return Err(anyhow!("ボリューム名が規則に合いません: {}", name));
    }
    Ok(())
}

/// バックアップ用の実体情報を返す（フェーズ4）。
///
/// 開いているボリュームは整合性のため退避できない（閉じてから呼ぶ）。
pub fn backup_info(config: &AgentConfig, name: &str) -> Result<BackupEntityInfo> {
    validate_name(name)?;
    if is_open(name) {
        anyhow::bail!("開いているボリュームはバックアップできません（先に閉じてください）");
    }
    let meta = std::fs::metadata(config.volume_backing_path(name))
        .with_context(|| format!("ボリューム {} の実体がありません", name))?;
    Ok(BackupEntityInfo {
        size_bytes: meta.len(),
    })
}

/// バックアップ用に実体の一部を読む。
pub fn backup_read(config: &AgentConfig, name: &str, offset: u64, len: u64) -> Result<Vec<u8>> {
    validate_name(name)?;
    if is_open(name) {
        anyhow::bail!("開いているボリュームはバックアップできません（先に閉じてください）");
    }
    let mut file = File::open(config.volume_backing_path(name))
        .with_context(|| format!("ボリューム {} の実体を開けません", name))?;
    file.seek(SeekFrom::Start(offset))
        .context("実体のシークに失敗しました")?;
    let mut buffer = vec![0u8; len as usize];
    file.read_exact(&mut buffer)
        .context("実体の読み取りに失敗しました")?;
    Ok(buffer)
}

/// リストア用に、受け側の一時ファイルへ書き込む。
///
/// 一時ファイルは実体と同じディレクトリに置き、確定（commit）で
/// 名前を付け替える。途中の中身は実体に影響しない。
pub fn backup_write(config: &AgentConfig, name: &str, offset: u64, bytes: &[u8]) -> Result<()> {
    validate_name(name)?;
    if is_open(name) {
        anyhow::bail!("開いているボリュームへはリストアできません（先に閉じてください）");
    }
    let path = config.volume_backup_temp_path(name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).context("実体の置き場を作れません")?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .context("リストア用一時ファイルを開けません")?;
    file.seek(SeekFrom::Start(offset))
        .context("一時ファイルのシークに失敗しました")?;
    file.write_all(bytes)
        .context("一時ファイルへの書き込みに失敗しました")?;
    Ok(())
}

/// リストアを確定する：一時ファイルの大きさとハッシュを照合してから
/// 実体へ付け替える。照合が合わなければ一時ファイルは残し、実体は無事。
pub fn backup_commit(
    config: &AgentConfig,
    name: &str,
    request: &BackupCommitRequest,
) -> Result<VolumeInfo> {
    validate_name(name)?;
    if is_open(name) {
        anyhow::bail!("開いているボリュームへはリストアできません（先に閉じてください）");
    }
    let temp_path = config.volume_backup_temp_path(name);
    let meta = std::fs::metadata(&temp_path).context("リストア用一時ファイルがありません")?;
    if meta.len() != request.size_bytes {
        anyhow::bail!(
            "一時ファイルの大きさが合いません（期待 {} バイト、実際 {} バイト）",
            request.size_bytes,
            meta.len()
        );
    }
    let digest = sha256_file(&temp_path)?;
    if digest != request.sha256_hex {
        anyhow::bail!("一時ファイルのハッシュが一致しません");
    }
    let backing_path = config.volume_backing_path(name);
    if let Some(parent) = backing_path.parent() {
        std::fs::create_dir_all(parent).context("実体の置き場を作れません")?;
    }
    std::fs::rename(&temp_path, &backing_path).context("実体への付け替えに失敗しました")?;
    volume_info(config, name)
}

/// リストアを中止する：一時ファイルを消す（実体には触らない）。
pub fn backup_abort(config: &AgentConfig, name: &str) -> Result<()> {
    validate_name(name)?;
    let path = config.volume_backup_temp_path(name);
    if path.exists() {
        std::fs::remove_file(&path).context("一時ファイルの削除に失敗しました")?;
    }
    Ok(())
}

/// ファイル全体の SHA-256（16 進文字列）。シャード側からも使う。
pub fn sha256_file(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path).context("ハッシュ用のファイルを開けません")?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .context("ハッシュ用の読み取りに失敗しました")?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// ボリューム実体を削除する。無ければ成功として扱う（冪等化）。
///
/// 一時マウントは削除に先立って外す（削除は明示操作のため）。
/// 使用中コンテナがいる場合、アンマウントが busy で失敗し、
/// そのエラーがそのまま返る（自然な歯止めとして使う）。
pub async fn remove_volume(config: &AgentConfig, name: &str) -> Result<()> {
    if !valid_volume_name(name) {
        return Err(anyhow!("ボリューム名が規則に合いません: {}", name));
    }
    let temp_path = config.volume_temp_mount_path(name);
    if is_mounted(&temp_path) {
        run_cmd("umount", &[&temp_path.to_string_lossy()], None)
            .await
            .context("一時マウントの解除に失敗しました")?;
    }
    let mount_path = config.volume_mount_path(name);
    if is_mounted(&mount_path) {
        run_cmd("umount", &[&mount_path.to_string_lossy()], None)
            .await
            .context("ボリュームのアンマウントに失敗しました（使用中の可能性）")?;
    }
    if is_open(name) {
        run_cmd("cryptsetup", &["close", &mapper_name(name)], None)
            .await
            .context("LUKS を閉じられませんでした")?;
    }
    let backing = config.volume_backing_path(name);
    if backing.exists() {
        std::fs::remove_file(&backing).context("実体ファイルの削除に失敗しました")?;
    }
    // マウント先と一時マウント先の空ディレクトリも片付ける
    // （remove_dir は空でなければ失敗する。その場合は残してよいので無視する）。
    let _ = std::fs::remove_dir(&mount_path);
    let _ = std::fs::remove_dir(&temp_path);
    Ok(())
}

/// 一時マウントする（運用者の作業用。DESIGN.md 第5.2節）。
///
/// 本体マウントからの bind マウントで、`<volumes_dir>/.tmp/<名前>` に出す。
/// 書き込みマウントは単一書き手の前提を守るため、稼働中コンテナが
/// このボリュームを使っている場合は拒否する。読み取り専用は並行可。
/// 既に同じモードでマウント済みなら、その情報をそのまま返す（冪等化）。
pub async fn mount_temp(
    config: &AgentConfig,
    name: &str,
    read_only: bool,
) -> Result<TempMountInfo> {
    if !valid_volume_name(name) {
        return Err(anyhow!("ボリューム名が規則に合いません: {}", name));
    }
    let mount_path = config.volume_mount_path(name);
    if !is_mounted(&mount_path) {
        return Err(anyhow!(
            "ボリュームが開いていません（先に open が必要です）: {}",
            name
        ));
    }
    let temp_path = config.volume_temp_mount_path(name);
    if let Some(options) = mount_options(&temp_path) {
        let existing_ro = options.split(',').any(|opt| opt == "ro");
        if existing_ro == read_only {
            return Ok(TempMountInfo {
                path: temp_path.to_string_lossy().into_owned(),
                read_only,
            });
        }
        return Err(anyhow!(
            "既に別のモードで一時マウント中です。先に unmount してください: {}",
            name
        ));
    }
    if !read_only && docker::any_running_container_uses_path(&mount_path.to_string_lossy()).await? {
        return Err(anyhow!(
            "稼働中コンテナが使用中のため、書き込みの一時マウントはできません: {}",
            name
        ));
    }
    std::fs::create_dir_all(&temp_path).context("一時マウント先を作れません")?;
    run_cmd(
        "mount",
        &[
            "--bind",
            &mount_path.to_string_lossy(),
            &temp_path.to_string_lossy(),
        ],
        None,
    )
    .await
    .context("一時マウントに失敗しました")?;
    if read_only {
        if let Err(err) = run_cmd(
            "mount",
            &["-o", "remount,ro,bind", &temp_path.to_string_lossy()],
            None,
        )
        .await
        {
            let _ = run_cmd("umount", &[&temp_path.to_string_lossy()], None).await;
            return Err(err).context("読み取り専用への切り替えに失敗しました");
        }
    }
    Ok(TempMountInfo {
        path: temp_path.to_string_lossy().into_owned(),
        read_only,
    })
}

/// 一時マウントを外す。外れていれば成功として扱う（冪等化）。
pub async fn unmount_temp(config: &AgentConfig, name: &str) -> Result<()> {
    if !valid_volume_name(name) {
        return Err(anyhow!("ボリューム名が規則に合いません: {}", name));
    }
    let temp_path = config.volume_temp_mount_path(name);
    if is_mounted(&temp_path) {
        run_cmd("umount", &[&temp_path.to_string_lossy()], None)
            .await
            .context("一時マウントの解除に失敗しました")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use liru_cluster_common::types::volume_key_passphrase;

    /// パスフレーズ入力が「16進文字列＋改行」になることを確かめる。
    #[test]
    fn passphrase_input_is_hex_line() {
        let key = vec![0xabu8, 0x01, 0xff];
        let b64 = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(&key)
        };
        let input = passphrase_input(&b64).expect("変換できるはずです");
        assert_eq!(input, b"ab01ff\n".to_vec());
        assert_eq!(volume_key_passphrase(&key), "ab01ff");
    }

    /// マッパー名の組み立て。
    #[test]
    fn mapper_name_prefixed() {
        assert_eq!(mapper_name("data-a"), "liru-data-a");
    }
}
