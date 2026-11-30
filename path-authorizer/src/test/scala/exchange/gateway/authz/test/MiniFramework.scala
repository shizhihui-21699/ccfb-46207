package exchange.gateway.authz.test

import sbt.testing._

/**
 * 极简 sbt 测试框架（零第三方依赖，离线可跑）。
 * 测试类实现 `def tests: Seq[(String, () => Unit)]`，断言失败抛 AssertionError。
 */
final class MiniFramework extends Framework {
  override val name: String = "mini"
  // 必须是普通类而非 Scala object：fork 测试 JVM 通过无参构造反射实例化 fingerprint
  override val fingerprints: Array[Fingerprint] = Array(new MiniFingerprint)
  override def runner(args: Array[String], remoteArgs: Array[String], loader: ClassLoader): Runner =
    new MiniRunner(args, remoteArgs, loader)
}

final class MiniFingerprint extends SubclassFingerprint {
  override val superclassName: String = "exchange.gateway.authz.test.MiniSuite"
  override val isModule: Boolean = true
  override val requireNoArgConstructor: Boolean = true
}

final class MiniRunner(args: Array[String], remoteArgs: Array[String], _loader: ClassLoader)
    extends Runner {
  override def tasks(list: Array[TaskDef]): Array[Task] =
    list.map(new MiniTask(_, _loader))
  override def done(): String = ""
  override def remoteArgs(): Array[String] = remoteArgs
  override def args(): Array[String] = args
}
final class MiniTask(td: TaskDef, loader: ClassLoader) extends Task {
  override def taskDef(): TaskDef = td
  override def execute(
      eventHandler: EventHandler,
      loggers: Array[Logger]
  ): Array[Task] = {
    // isModule=true 的 fingerprint 只会投递 Scala object；类名 + "$" 是其模块类
    val moduleClass = td.fullyQualifiedName() + "$"
    val obj =
      try Class.forName(moduleClass, true, loader).getField("MODULE$").get(null)
      catch {
        case _: ClassNotFoundException =>
          // 基类 trait 等非 object 目标：跳过而不是让整个测试运行崩溃
          loggers.foreach(_.warn(s"跳过非 object 测试目标: ${td.fullyQualifiedName()}"))
          return Array.empty
      }
    val suite = obj.asInstanceOf[MiniSuite]
    suite.tests.foreach {
      case (name, body) =>
        val start = System.nanoTime()
        try {
          body()
          emit(eventHandler, Status.Success, None, name, start)
        } catch {
          case t: Throwable =>
            loggers.foreach(_.error(s"  ✗ $name -> ${t.getMessage}"))
            emit(eventHandler, Status.Failure, Some(t), name, start)
        }
    }
    Array.empty
  }

  private def emit(
      eventHandler: EventHandler,
      resultStatus: Status,
      t: Option[Throwable],
      name: String,
      startNanos: Long
  ): Unit =
    eventHandler.handle(new Event {
      override val fullyQualifiedName: String = td.fullyQualifiedName()
      override val fingerprint: Fingerprint = td.fingerprint()
      override val selector: Selector = new TestSelector(name)
      override val status: Status = resultStatus
      override val throwable: OptionalThrowable =
        t.map(e => new OptionalThrowable(e)).getOrElse(new OptionalThrowable())
      override val duration: Long = (System.nanoTime() - startNanos) / 1000
    })

  override def tags(): Array[String] = Array.empty
}

/** 测试基类：对象继承它并声明 tests。 */
trait MiniSuite {
  def tests: Seq[(String, () => Unit)]

  def check(cond: Boolean, msg: => String): Unit =
    if (!cond) throw new AssertionError(msg)

  def eq[A](actual: A, expected: A, ctx: String = ""): Unit =
    if (actual != expected)
      throw new AssertionError(s"$ctx 期望<$expected> 实际<$actual>")

  /** 取 Either 的左值；若实际是 Right 则测试失败（替代已废弃的 .left.get）。 */
  def leftValue[L, R](either: Either[L, R], ctx: String = ""): L =
    either match {
      case Left(v)  => v
      case Right(v) => throw new AssertionError(s"$ctx 期望 Left 实际 Right($v)")
    }
}
