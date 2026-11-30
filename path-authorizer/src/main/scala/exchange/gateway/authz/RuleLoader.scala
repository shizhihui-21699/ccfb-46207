package exchange.gateway.authz

import scala.annotation.tailrec
import scala.io.Source
import scala.util.control.NonFatal

/**
 * 文本规则加载器。一行一条规则，# 开头为注释，字段以空白分隔：
 *
 * {{{
 * # id       方法(逗号分隔, * 为任意)   优先级   角色(可写 - 表示无角色)   正则
 * R001        POST,PUT                   100      trader                    /api/v1/order(/.*)?
 * R002        *                          10       -                         /health
 * R003        GET                        50       risk                      /api/v1/risk/.*
 * }}}
 *
 * 规则 id 必须非空；方法非法、字段缺失都会带行号返回错误，避免静默丢规则。
 */
object RuleLoader {

  final case class LoadError(line: Int, message: String) {
    override def toString: String = s"第 $line 行: $message"
  }

  def loadFromFile(path: String): Either[LoadError, Vector[Rule]] =
    try {
      val src = Source.fromFile(path, "UTF-8")
      try parse(src.getLines().toVector)
      finally src.close()
    } catch {
      case NonFatal(e) => Left(LoadError(0, s"读取规则文件失败: ${e.getMessage}"))
    }

  def parse(lines: Iterable[String]): Either[LoadError, Vector[Rule]] = {
    val active = lines.zipWithIndex.collect {
      case (raw, idx) if raw.trim.nonEmpty && !raw.trim.startsWith("#") =>
        (raw.trim, idx + 1)
    }.toVector

    @tailrec
    def go(
        pending: Vector[(String, Int)],
        index: Int,
        acc: Vector[Rule]
    ): Either[LoadError, Vector[Rule]] =
      pending.headOption match {
        case None => Right(acc)
        case Some((line, lineNo)) =>
          parseLine(line, lineNo, index) match {
            case Left(err)   => Left(err)
            case Right(rule) => go(pending.tail, index + 1, acc :+ rule)
          }
      }

    go(active, 0, Vector.empty)
  }

  private def parseLine(line: String, lineNo: Int, index: Int): Either[LoadError, Rule] = {
    // 正则字段允许包含空白以外的任意字符，因此只切前 5 段，剩余部分整体作为正则
    val parts = line.split("\\s+", 5)
    if (parts.length < 5)
      return Left(
        LoadError(lineNo, s"字段不足，期望 5 列(id 方法 优先级 角色 正则)，实际 ${parts.length} 列")
      )

    val id = parts(0)
    val methodPart = parts(1)
    val prioPart = parts(2)
    val rolePart = parts(3)
    val patternPart = parts(4)

    if (id.isEmpty) return Left(LoadError(lineNo, "规则 id 为空"))

    val methodsEither: Either[LoadError, Set[Method]] =
      methodPart.split(",").toVector.partitionMap(Method.parse(_).toRight("bad")) match {
        case (Nil, methods) => Right(methods.toSet)
        case (bad, _)       => Left(LoadError(lineNo, s"未知 HTTP 方法: ${bad.mkString(",")}"))
      }

    val priorityEither: Either[LoadError, Int] =
      try Right(prioPart.trim.toInt)
      catch {
        case _: NumberFormatException =>
          Left(LoadError(lineNo, s"优先级不是整数: $prioPart"))
      }

    for {
      methods <- methodsEither.filterOrElse(_.nonEmpty, LoadError(lineNo, "方法集合为空"))
      priority <- priorityEither
    } yield {
      val role = rolePart.trim match {
        case "-" | "" => None
        case r        => Some(r)
      }
      Rule(id, methods, patternPart.trim, role, priority, index)
    }
  }
}

/** 编程式构造规则的轻量 DSL，适合在 Scala 代码或测试里声明规则。 */
object RuleDsl {

  final class RuleBuilder private[authz] (id: String, index: Int) {
    private var methods: Set[Method] = Set(Method.ANY)
    private var priority: Int = 0
    private var role: Option[String] = None

    def methods(ms: Method*): RuleBuilder = { methods = ms.toSet; this }
    def priority(p: Int): RuleBuilder = { priority = p; this }
    def requireRole(r: String): RuleBuilder = { role = Some(r); this }
    def pattern(regex: String): Rule = Rule(id, methods, regex, role, priority, index)
  }

  def rule(id: String, index: Int)(f: RuleBuilder => Rule): Rule =
    f(new RuleBuilder(id, index))
}
