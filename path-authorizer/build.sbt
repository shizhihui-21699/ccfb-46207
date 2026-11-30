ThisBuild / scalaVersion := "2.13.16"
ThisBuild / organization := "exchange.gateway"
ThisBuild / version      := "1.0.0"

// 零第三方运行时依赖：仅用 JDK 的 java.util.regex，避免引入额外的正则语义差异。
lazy val root = (project in file("."))
  .settings(
    name := "path-authorizer",
    scalacOptions ++= Seq(
      "-deprecation",
      "-feature",
      "-unchecked",
      "-Xlint:_",
      "-Wdead-code",
      "-Wextra-implicit",
      "-Wunused:_",
      "-encoding", "UTF-8"
    ),
    Compile / run / fork := true,
    Test / fork := true,
    Test / javaOptions ++= Seq("-Dfile.encoding=UTF-8"),
    // sbt 测试接口仅在测试期需要；运行期仍然零第三方依赖
    libraryDependencies += "org.scala-sbt" % "test-interface" % "1.0" % Test,
    // 自带极简测试运行器，不依赖 scalatest，保证离线也能跑。
    Test / testFrameworks := Seq(TestFramework("exchange.gateway.authz.test.MiniFramework"))
  )
