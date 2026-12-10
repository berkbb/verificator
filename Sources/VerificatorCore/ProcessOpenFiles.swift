// SPDX-License-Identifier: GPL-3.0-only
import Darwin
import Foundation

/// Bir sürecin açık tuttuğu dosya yollarını libproc ile salt-okunur listeler
/// (`PROC_PIDLISTFDS` + `PROC_PIDFDVNODEPATHINFO`). Alt süreç başlatmaz, hedef sürece dokunmaz.
public enum ProcessOpenFiles {
    /// Döndürülecek tekil yol sayısı için varsayılan üst sınır.
    public static let defaultLimit = 512

    public enum Failure: String, Sendable, Equatable, Hashable, Codable {
        /// Süreç başka bir kullanıcıya ait (EPERM / EACCES).
        case permissionDenied
        /// Süreç yok ya da okuma sırasında sonlandı (ESRCH).
        case processNotFound
        case other
    }

    public struct Listing: Sendable, Equatable, Hashable, Codable {
        /// Tekilleştirilmiş yollar; dosya tanımlayıcı sırasını korur.
        public let paths: [String]
        /// Üst sınır nedeniyle en az bir tekil yol dışarıda kaldıysa `true`.
        public let isTruncated: Bool

        public init(paths: [String], isTruncated: Bool) {
            self.paths = paths
            self.isTruncated = isTruncated
        }
    }

    public enum ReadResult: Sendable, Equatable {
        /// Süreç okunabildi; `paths` boşsa sürecin yolu çözülebilen açık dosyası yoktur.
        case files(Listing)
        /// Süreç okunamadı; ham `errno` değerini taşır.
        case unreadable(Failure, errno: Int32)
    }

    /// Ham `errno` değerini okunamama nedenine eşler.
    public static func failure(forErrno code: Int32) -> Failure {
        switch code {
        case EPERM, EACCES: .permissionDenied
        case ESRCH: .processNotFound
        default: .other
        }
    }

    /// `pid` sürecinin açık dosya yollarını okur; en fazla `limit` tekil yol döner.
    public static func read(pid: Int32, limit: Int = defaultLimit) -> ReadResult {
        errno = 0
        let estimatedBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard estimatedBytes > 0 else {
            let code = errno
            return .unreadable(failure(forErrno: code), errno: code)
        }
        let stride = MemoryLayout<proc_fdinfo>.stride
        let countGuess = Int(estimatedBytes) / stride + 16
        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: countGuess)
        errno = 0
        let actualBytes = fds.withUnsafeMutableBytes { buf in
            proc_pidinfo(pid, PROC_PIDLISTFDS, 0, buf.baseAddress, Int32(buf.count))
        }
        guard actualBytes > 0 else {
            let code = errno
            // errno temizse çağrı başarılıdır ve sürecin hiç açık tanımlayıcısı yoktur.
            return code == 0 ? .files(Listing(paths: [], isTruncated: false)) : .unreadable(failure(forErrno: code), errno: code)
        }
        let fdCount = min(fds.count, Int(actualBytes) / stride)

        var paths: [String] = []
        var seen: Set<String> = []
        var isTruncated = false
        var info = vnode_fdinfowithpath()
        let infoSize = Int32(MemoryLayout<vnode_fdinfowithpath>.stride)

        for idx in 0..<fdCount {
            let fd = fds[idx]
            guard fd.proc_fdtype == UInt32(PROX_FDTYPE_VNODE) else { continue }
            errno = 0
            let readSize = proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDVNODEPATHINFO, &info, infoSize)
            guard readSize == infoSize else {
                // Süreç okuma sırasında sonlandıysa kısmi liste yerine açık bir sonuç döndürülür.
                if errno == ESRCH { return .unreadable(.processNotFound, errno: ESRCH) }
                // Tanımlayıcı arada kapanmış olabilir; yalnızca bu kayıt atlanır.
                continue
            }
            let path = withUnsafeBytes(of: &info.pvip.vip_path) { raw in
                String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
            }
            // Yolu çözülemeyen (ör. silinmiş) vnode kayıtları boş yol döndürür.
            guard !path.isEmpty, !seen.contains(path) else { continue }
            guard paths.count < limit else {
                isTruncated = true
                break
            }
            seen.insert(path)
            paths.append(path)
        }
        return .files(Listing(paths: paths, isTruncated: isTruncated))
    }
}
