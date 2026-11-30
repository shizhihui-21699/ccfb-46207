package exchange.gateway.authz

/** HTTP 方法。网关规则通常按方法区分，授权与路由必须使用同一份方法定义。 */
sealed abstract class Method(val name: String)

object Method {
  case object GET     extends Method("GET")
  case object POST    extends Method("POST")
  case object PUT     extends Method("PUT")
  case object DELETE  extends Method("DELETE")
  case object PATCH   extends Method("PATCH")
  case object HEAD    extends Method("HEAD")
  case object OPTIONS extends Method("OPTIONS")
  /** 通配方法：规则不区分方法时使用。 */
  case object ANY     extends Method("*")

  private val byName: Map[String, Method] =
    Seq(GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS, ANY)
      .map(m => m.name -> m)
      .toMap

  /** 解析失败返回 None，由调用方决定 fail-closed（拒绝）还是报配置错误。 */
  def parse(raw: String): Option[Method] = byName.get(raw.trim.toUpperCase)
}

/**
 * 一条授权规则。
 *
 * @param id       规则唯一标识，写入审计日志，便于回放定位
 * @param methods  规则适用的 HTTP 方法集合；包含 [[Method.ANY]] 表示对所有方法生效
 * @param pattern  规则编写者书写的正则（允许带 ^/$ 等锚点，编译时统一归一化）
 * @param role     命中后要求的交易员权限标识；为空表示命中即允许（仅用于公开接口）
 * @param priority 优先级，数值越大越优先；同优先级按声明顺序（index）保证确定性
 * @param index    规则在配置中的声明序号，仅用于同优先级下的稳定排序
 */
final case class Rule(
    id: String,
    methods: Set[Method],
    pattern: String,
    role: Option[String],
    priority: Int,
    index: Int
) {
  def appliesTo(method: Method): Boolean =
    methods.contains(Method.ANY) || methods.contains(method)
}

/** 归一化阶段的失败原因。任何失败都会让该请求 fail-closed（拒绝），绝不放行。 */
sealed abstract class PathError(val code: String, val message: String)

object PathError {
  case object EmptyPath extends PathError("EMPTY_PATH", "请求路径为空")
  final case class BadPercentEncoding(segment: String)
      extends PathError("BAD_PERCENT_ENCODING", s"非法的百分号编码: $segment")
  final case class EncodedSeparator(raw: String)
      extends PathError("ENCODED_SEPARATOR", s"路径段中出现编码后的分隔符(/或\\): $raw")
  final case class NulOrControl(raw: String)
      extends PathError("NUL_OR_CONTROL", s"路径段包含 NUL 或控制字符: $raw")
  final case class DotSegment(segment: String)
      extends PathError("DOT_SEGMENT", s"路径包含 . 或 .. 段: $segment")
  final case class Backslash(raw: String)
      extends PathError("BACKSLASH", s"路径包含反斜杠: $raw")
  final case class EmptySegment(raw: String)
      extends PathError("EMPTY_SEGMENT", s"路径包含空段(重复斜杠): $raw")
  final case class TooLong(length: Int, limit: Int)
      extends PathError("TOO_LONG", s"路径长度 $length 超过上限 $limit")
}

/** Lint 发现项的严重级别。Error 必须在启动阶段阻断，Warning 需要人工确认。 */
sealed abstract class LintSeverity(val rank: Int)
object LintSeverity {
  case object Warning extends LintSeverity(0)
  case object Error   extends LintSeverity(1)
}

final case class LintFinding(
    severity: LintSeverity,
    ruleId: String,
    code: String,
    message: String
)

/**
 * 单次授权判定结果。
 *
 * @param allowed      是否放行
 * @param matchedRule  命中的规则 id；无命中（默认拒绝）时为 None
 * @param requiredRole 命中规则要求的角色
 * @param reason       机器可读的判定原因，写审计日志
 * @param canonicalPath 实际参与匹配的规范化路径；审计与排查必须记录它
 */
final case class AuthzResult(
    allowed: Boolean,
    matchedRule: Option[String],
    requiredRole: Option[String],
    reason: String,
    canonicalPath: String
)
