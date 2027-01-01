// The same checks as .github/workflows/ci.yml, for teams that use Jenkins. The machine
// needs Python 3.12 or newer, Node.js 22.12 or newer, Docker and make.
pipeline {
    agent any

    options {
        timeout(time: 30, unit: 'MINUTES')
    }

    stages {
        stage('Prepare') {
            steps {
                sh 'make install-dev frontend-install'
            }
        }

        stage('Check') {
            steps {
                sh 'make frontend-build check'
            }
        }

        stage('Image') {
            steps {
                sh 'make docker-build'
            }
        }
    }

    post {
        always {
            deleteDir()
        }
    }
}
