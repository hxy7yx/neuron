#include <sys/time.h>

#include <gtest/gtest.h>

#include "jwt.h"
#include "utils/neu_jwt.h"

#include "utils/log.h"

zlog_category_t *neuron = NULL;
TEST(JwtTest, SetJwt)
{
    char *token = NULL;

    EXPECT_EQ(0, neu_jwt_init((char *) "./config"));

    EXPECT_EQ(0, neu_jwt_new(&token, "admin"));
    EXPECT_GE(strlen(token), 400);

    jwt_free_str(token);
}

TEST(JwtTest, JwtValidate)
{
    char *token         = NULL;
    char  b_token[1024] = { 0 };

    EXPECT_EQ(0, neu_jwt_init((char *) "./config"));
    EXPECT_EQ(0, neu_jwt_new(&token, "admin"));

    snprintf(b_token, sizeof(b_token), "Bearer %s", token);

    EXPECT_EQ(0, neu_jwt_validate(b_token));

    jwt_free_str(token);
}

TEST(JwtTest, ExplicitLocalAdmin)
{
    ASSERT_EQ(0, neu_jwt_init("./config"));
    EXPECT_FALSE(neu_jwt_is_local_admin(nullptr));
    EXPECT_FALSE(neu_jwt_is_local_admin("Bearer invalid"));
    for (const char *name : { "admin", "observer" }) {
        char *token = NULL;
        ASSERT_EQ(0, neu_jwt_new(&token, name));
        ASSERT_NE(nullptr, token);
        const std::string bearer = std::string("Bearer ") + token;
        EXPECT_FALSE(neu_jwt_is_local_admin(token));
        EXPECT_EQ(strcmp(name, "admin") == 0,
                  neu_jwt_is_local_admin(bearer.c_str()));
        jwt_free_str(token);
    }
}

int main(int argc, char **argv)
{
    zlog_init("./config/dev.conf");
    neuron = zlog_get_category("neuron");
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
