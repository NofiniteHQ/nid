module example

go 1.26.3

require (
	github.com/NofiniteHQ/nid/go v0.0.0-00010101000000-000000000000
	github.com/joho/godotenv v1.5.1
)

require github.com/golang-jwt/jwt/v5 v5.3.1 // indirect

replace github.com/NofiniteHQ/nid/go => ../../
