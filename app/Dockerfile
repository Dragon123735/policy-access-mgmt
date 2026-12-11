# Build context is the REPO ROOT (the build bundles ../policies as sample data):
#   docker build -f app/Dockerfile -t pac-app .

# ---- build stage ----------------------------------------------------------------------------
FROM gradle:8.10.2-jdk17 AS build
WORKDIR /src
COPY settings.gradle.kts build.gradle.kts ./
COPY app/build.gradle.kts app/
COPY cli/build.gradle.kts cli/
# Warm the dependency cache in its own layer (re-used until a build file changes).
RUN gradle --no-daemon :app:dependencies > /dev/null || true
COPY policies policies
COPY app/src app/src
RUN gradle --no-daemon :app:bootJar -x test

# ---- runtime stage --------------------------------------------------------------------------
FROM eclipse-temurin:17-jre
RUN groupadd --system pac && useradd --system --gid pac --no-create-home pac
WORKDIR /app
COPY --from=build /src/app/build/libs/*.jar app.jar
USER pac
EXPOSE 8080
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75"
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
