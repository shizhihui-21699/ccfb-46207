package exchange.gateway.authz

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.{CodingErrorAction, StandardCharsets}

/**
 * 规范化配置。默认值取安全优先（fail-closed），兼容旧行为的开关显式打开。
 *
 * @param maxPathLength          原始路径长度上限，超长直接拒绝（防超长输入打 CPU/内存）
 * @param collapseEmptySegments  是否合并重复斜杠产生的空段；默认拒绝而不是静默合并
 * @param allowTrailingSlash     是否保留结尾斜杠（保留时规范化结果也带斜杠，规则需自行决定是否匹配）
 * @param rejectDotSegments      是否拒绝 "." / ".." 段；默认拒绝，避免任何路径穿越语义
 */
final case class NormalizerConfig(
    maxPathLength: Int = 8192,
    collapseEmptySegments: Boolean = false,
    allowTrailingSlash: Boolean = true,
    rejectDotSegments: Boolean = true
)

/**
 * 请求路径规范化。
 *
 * 处理顺序（顺序本身就是安全属性，不可调整）：
 *   1. 按原始字符切下 query / fragment —— 分隔符 ? # 是语法字符，不参与解码
 *   2. 长度与绝对路径校验、原始反斜杠检查
 *   3. 按 "/" 切段，逐段处理（绝不先解码再切段，否则 %2F 会伪造分隔符）
 *   4. 段内检查编码后的分隔符 %2F %5C
 *   5. 逐段百分号解码（UTF-8），解码后检查 NUL/控制字符、"."/".." 段、空段
 *   6. 用解码后的逻辑段重建规范路径，授权与路由都只认这一个结果
 *
 * 规则匹配的是「解码后的逻辑路径」，例如 /api/%E6%9C%9F 与 /api/期 规范化后相同。
 */
final class PathNormalizer(config: NormalizerConfig = NormalizerConfig()) {

  /** 规范化入口。失败返回 Left，调用方必须按拒绝处理。 */
  def normalize(requestTarget: String): Either[PathError, String] = {
    if (requestTarget == null || requestTarget.isEmpty) return Left(PathError.EmptyPath)

    // 1. query / fragment 在任何解码之前剥离（此时 ? # 一定是语法分隔符）
    val pathOnly = stripQueryAndFragment(requestTarget)

    // 2. 长度 / 绝对路径 / 原始反斜杠
    if (pathOnly.length > config.maxPathLength)
      return Left(PathError.TooLong(pathOnly.length, config.maxPathLength))
    if (pathOnly.isEmpty || pathOnly.charAt(0) != '/')
      return Left(PathError.EmptyPath)
    if (pathOnly.indexOf('\\') >= 0)
      return Left(PathError.Backslash(pathOnly))

    // 3. 切段。origin-form 一定以 / 开头，首个空段是根，不是非法空段
    val rawSegments = splitOnSlash(pathOnly)
    val hadTrailingSlash = pathOnly.charAt(pathOnly.length - 1) == '/'

    val builder = Vector.newBuilder[String]
    var i = 1 // 跳过根空段
    val segmentCount = rawSegments.length
    while (i < segmentCount) {
      val raw = rawSegments(i)
      val isLast = i == segmentCount - 1

      if (raw.isEmpty) {
        // 结尾空段来自 trailing slash；中间空段来自重复斜杠
        if (isLast && hadTrailingSlash) {
          if (!config.allowTrailingSlash) return Left(PathError.EmptySegment(pathOnly))
          // 结尾空段不进入 builder，重建时统一补斜杠
        } else if (config.collapseEmptySegments) {
          // 兼容模式：静默丢弃重复斜杠空段
        } else {
          return Left(PathError.EmptySegment(pathOnly))
        }
      } else {
        val canonical = canonicalizeSegment(raw) match {
          case Left(err)        => return Left(err)
          case Right(segment)   => segment
        }
        builder += canonical
      }
      i += 1
    }

    val segments = builder.result()
    val suffix = if (hadTrailingSlash && config.allowTrailingSlash && segments.nonEmpty) "/" else ""
    Right("/" + segments.mkString("/") + suffix)
  }

  private def stripQueryAndFragment(target: String): String = {
    var i = 0
    val n = target.length
    while (i < n) {
      val c = target.charAt(i)
      if (c == '?' || c == '#') return target.substring(0, i)
      i += 1
    }
    target
  }

  /** 手工 split，保留空段，不依赖 String.split 的尾部空段丢弃语义。 */
  private def splitOnSlash(path: String): Vector[String] = {
    val out = Vector.newBuilder[String]
    val cur = new StringBuilder
    var i = 0
    val n = path.length
    while (i < n) {
      val c = path.charAt(i)
      if (c == '/') {
        out += cur.toString
        cur.clear()
      } else {
        cur.append(c)
      }
      i += 1
    }
    out += cur.toString
    out.result()
  }

  private def canonicalizeSegment(raw: String): Either[PathError, String] = {
    // 4. 编码分隔符必须在解码前识别：%2F / %5C（大小写不敏感）
    var i = 0
    val n = raw.length
    while (i < n) {
      if (raw.charAt(i) == '%' && i + 2 < n) {
        val h1 = Character.toLowerCase(raw.charAt(i + 1))
        val h2 = Character.toLowerCase(raw.charAt(i + 2))
        if ((h1 == '2' && (h2 == 'f')) || (h1 == '5' && h2 == 'c'))
          return Left(PathError.EncodedSeparator(raw))
      }
      i += 1
    }

    // 5. 百分号解码（UTF-8，逐段独立，段内不会出现真实的 /）
    val decoded = percentDecode(raw) match {
      case Left(err)      => return Left(err)
      case Right(text)    => text
    }

    // NUL 与控制字符：容器、日志、下游框架对这些字符的处理各不相同，一律拒绝
    var j = 0
    while (j < decoded.length) {
      val ch = decoded.charAt(j)
      if (ch < 0x20 || ch == 0x7f) return Left(PathError.NulOrControl(raw))
      j += 1
    }

    // "."/".." 段：规范化路径里不允许保留，也不尝试 RFC3986 的 remove_dot_segments
    // —— 对授权组件来说，静默改写路径反而制造授权与路由的视图差异，直接拒绝最稳
    if (config.rejectDotSegments && (decoded == "." || decoded == ".."))
      return Left(PathError.DotSegment(raw))

    Right(decoded)
  }

  /**
   * 自实现百分号解码：
   *  - '%' 后必须是两位十六进制，否则 BadPercentEncoding
   *  - 字节流按 UTF-8 解码，非法序列报错（不使用静默替换字符，避免规则视图不一致）
   *  - '+' 在 path 中是字面加号，不转空格
   */
  private def percentDecode(raw: String): Either[PathError, String] = {
    val bytes = new ByteArrayOutputStream(Math.max(16, raw.length))
    var i = 0
    val n = raw.length
    try {
      while (i < n) {
        val c = raw.charAt(i)
        if (c == '%') {
          if (i + 2 >= n) return Left(PathError.BadPercentEncoding(raw))
          val hi = hexValue(raw.charAt(i + 1))
          val lo = hexValue(raw.charAt(i + 2))
          if (hi < 0 || lo < 0) return Left(PathError.BadPercentEncoding(raw))
          bytes.write((hi << 4) | lo)
          i += 3
        } else {
          // 取下一个 '%' 之前的整段字面量，按 UTF-8 整体编码，
          // 不能逐 char 处理：增补字符（emoji 等）是代理对，逐 char 会写坏字节
          var j = i
          while (j < n && raw.charAt(j) != '%') j += 1
          bytes.write(raw.substring(i, j).getBytes(StandardCharsets.UTF_8))
          i = j
        }
      }
      // 严格 UTF-8：非法字节序列直接报错，绝不使用替换字符（替换字符会制造规则视图差异）
      val decoder = StandardCharsets.UTF_8
        .newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
      Right(decoder.decode(ByteBuffer.wrap(bytes.toByteArray)).toString)
    } catch {
      // UTF-8 严格解码失败时 CharacterCodingException 的子类会被包装抛出
      case _: Exception => Left(PathError.BadPercentEncoding(raw))
    }
  }

  private def hexValue(c: Char): Int = {
    if (c >= '0' && c <= '9') c - '0'
    else if (c >= 'a' && c <= 'f') c - 'a' + 10
    else if (c >= 'A' && c <= 'F') c - 'A' + 10
    else -1
  }
}
